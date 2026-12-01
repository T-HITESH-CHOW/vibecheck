"""Scanner worker.

Claims queued jobs with a database-backed queue (FOR UPDATE SKIP LOCKED via
claim_scan_jobs), extracts the stored archive into a temporary directory,
runs the allowlisted tools and persists normalized findings.

Run one pass:      python -m app.worker --once
Run continuously:  python -m app.worker
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import threading
import time
import traceback
from pathlib import Path
from typing import Any

from app.ai.jobs import AiJobRepository, process_pending
from app.ai.workspace_ai import WorkspaceAi
from app.assistant.runner import process_pending as process_assessments
from app.assistant.store import AssessmentRepository
from app.config import settings
from app.recovery import RecoveryScheduler
from app.repository import ScanRepository, utcnow
from app.scanners.adapters.base import ScanOptions
from app.scanners.engine import run_source_scan
from app.storage import (
    ArchiveError,
    cleanup,
    read_source,
    safe_extract,
    store_scanner_output,
    work_directory,
)

DEFAULT_KINDS = ["native_secrets", "static_checks", "semgrep", "gitleaks", "osv"]
CANCEL_POLL_SECONDS = 2.0

ai_repo = AiJobRepository()
assessment_repo = AssessmentRepository()


async def run_job(repo: ScanRepository, job: dict[str, Any]) -> None:
    scan_id = job["scan_id"]
    job_id = job["id"]
    started = time.monotonic()

    scan = await repo.get_scan(scan_id)
    if not scan:
        await repo.finish_job(
            job_id, {"status": "failed", "error_message": "Scan disappeared."}
        )
        return

    if scan["status"] == "cancelled":
        await repo.finish_job(job_id, {"status": "cancelled", "finished_at": utcnow()})
        return

    if scan["status"] == "queued":
        await repo.update_scan(scan_id, {"status": "running", "started_at": utcnow()})

    source = await repo.get_source(scan["source_id"]) if scan.get("source_id") else None
    if not source or not source.get("storage_path"):
        await repo.finish_job(
            job_id,
            {
                "status": "failed",
                "error_message": "No stored source archive for this scan.",
                "finished_at": utcnow(),
            },
        )
        await finalize(repo, scan_id, failed_reason="No stored source archive.")
        return

    try:
        data = read_source(source["storage_path"])
    except ArchiveError as exc:
        await repo.finish_job(
            job_id,
            {"status": "failed", "error_message": exc.message, "finished_at": utcnow()},
        )
        await finalize(repo, scan_id, failed_reason=exc.message)
        return

    with work_directory() as tmp:
        root = Path(tmp) / "src"
        try:
            safe_extract(data, root)
        except ArchiveError as exc:
            await repo.finish_job(
                job_id,
                {"status": "failed", "error_message": exc.message, "finished_at": utcnow()},
            )
            await finalize(repo, scan_id, failed_reason=exc.message)
            return

        requested = _requested_config(scan)
        kinds = _kinds_for(job["kind"], requested)
        options = _options_for(job["kind"], requested)

        # Cancelling a running scan has to stop the scanner, not just mark a row
        # on the next poll: a watcher reads the scan status and trips the event
        # the adapter checks while the subprocess is alive.
        cancel = threading.Event()
        stop = asyncio.Event()

        async def watch_cancel() -> None:
            while not stop.is_set():
                try:
                    await asyncio.wait_for(stop.wait(), timeout=CANCEL_POLL_SECONDS)
                    return
                except asyncio.TimeoutError:
                    pass
                fresh = await repo.get_scan(scan_id)
                if fresh and fresh.get("status") == "cancelled":
                    cancel.set()
                    return

        watcher = asyncio.create_task(watch_cancel())
        try:
            output = await asyncio.to_thread(run_source_scan, root, kinds, options, cancel)
        finally:
            stop.set()
            watcher.cancel()

        if cancel.is_set():
            await repo.finish_job(
                job_id,
                {
                    "status": "cancelled",
                    "finished_at": utcnow(),
                    "error_message": "Cancelled by a workspace manager.",
                },
            )
            cleanup(str(root))
            return

        # Raw scanner JSON is kept beside the stored source for audit.
        for tool_result in output.coverage.tools:
            payload = output.raw_outputs.get(tool_result.tool)
            if payload is not None:
                tool_result.raw_ref = store_scanner_output(scan_id, tool_result.tool, payload)

        saved = await repo.save_findings(scan, output.dedupe())

        evidence_rows = []
        for finding in saved:
            row = next(
                (f for f in output.findings if f.fingerprint == finding.get("fingerprint")),
                None,
            )
            if row and row.evidence:
                evidence_rows.append(
                    {
                        "workspace_id": scan["workspace_id"],
                        "finding_id": finding["id"],
                        "kind": "scanner_output",
                        "file_path": row.file_path or None,
                        "line_start": row.line_start or None,
                        "snippet": row.evidence,
                        "metadata": {"scanner": row.scanner, "rule_id": row.rule_id},
                    }
                )
        await repo.add_evidence(evidence_rows)

        duration = int((time.monotonic() - started) * 1000)
        coverage = output.coverage.as_dict()
        status, detail = _job_outcome(job["kind"], output)

        if job["kind"] == "all":
            await repo.finish_job(
                job_id,
                {
                    "status": status,
                    "finished_at": utcnow(),
                    "error_message": None,
                    "output_ref": json.dumps(coverage)[:2000],
                },
            )
        else:
            await repo.finish_job(
                job_id,
                {
                    "status": status,
                    "finished_at": utcnow(),
                    "error_message": None if status in {"completed", "skipped"} else detail[:500],
                    "output_ref": json.dumps(
                        {"tool_runs": coverage.get("tool_runs", []), "duration_ms": duration}
                    )[:2000],
                },
            )

        await merge_coverage(repo, scan_id, coverage, len(saved))

    cleanup(str(root))


async def merge_coverage(
    repo: ScanRepository, scan_id: str, coverage: dict[str, Any], findings: int
) -> None:
    scan = await repo.get_scan(scan_id)
    if not scan:
        return

    existing = scan.get("coverage") or {}
    if isinstance(existing, str):
        try:
            existing = json.loads(existing)
        except json.JSONDecodeError:
            existing = {}

    merged_scanners = {**(existing.get("scanners") or {}), **(coverage.get("scanners") or {})}
    merged = {
        **(existing if isinstance(existing, dict) else {}),
        "scanners": merged_scanners,
        "tool_runs": (existing.get("tool_runs") or []) + (coverage.get("tool_runs") or []),
        "technologies": coverage.get("technologies") or existing.get("technologies") or [],
        "limitations": sorted(
            set((existing.get("limitations") or []) + (coverage.get("limitations") or []))
        ),
        "scanner_versions": {
            **(existing.get("scanner_versions") or {}),
            **{run["tool"]: run.get("version") for run in coverage.get("tool_runs") or []},
        },
    }

    await repo.update_scan(
        scan_id,
        {
            "coverage": merged,
            "findings_total": findings,
            "scanner_versions": merged.get("scanner_versions") or {},
        },
    )


async def finalize(repo: ScanRepository, scan_id: str, *, failed_reason: str | None = None) -> None:
    scan = await repo.get_scan(scan_id)
    if not scan or scan["status"] not in ("queued", "running"):
        return

    if failed_reason:
        await repo.update_scan(
            scan_id,
            {"status": "failed", "error_message": failed_reason, "completed_at": utcnow()},
        )
        return

    db = repo._db  # noqa: SLF001 - repository is the worker's own object
    jobs = await db.select(
        "scan_jobs", params={"scan_id": f"eq.{scan_id}", "select": "status"}
    )
    states = {row["status"] for row in jobs}
    terminal = {"completed", "failed", "cancelled", "skipped"}

    if states and states <= terminal:
        ok = states <= {"completed", "skipped"}
        await repo.update_scan(
            scan_id,
            {
                "status": "completed" if ok else "failed",
                "completed_at": utcnow(),
            },
        )


def _requested_config(scan: dict[str, Any]) -> dict[str, Any]:
    """Scanner selection and options recorded when the scan was created."""
    coverage = scan.get("coverage")
    if isinstance(coverage, str):
        try:
            coverage = json.loads(coverage)
        except json.JSONDecodeError:
            coverage = None
    if not isinstance(coverage, dict):
        return {}
    requested = coverage.get("requested")
    return requested if isinstance(requested, dict) else {}


def _kinds_for(kind: str, requested: dict[str, Any]) -> list[str]:
    if kind != "all":
        return [kind]
    selected = requested.get("scanners")
    if isinstance(selected, list) and selected:
        # Only registry names survive, in a fixed order, so a client cannot
        # smuggle an arbitrary executable into the run.
        return [name for name in DEFAULT_KINDS if name in selected]
    return list(DEFAULT_KINDS)


def _options_for(kind: str, requested: dict[str, Any]) -> ScanOptions:
    raw = requested.get(kind)
    if not isinstance(raw, dict):
        return ScanOptions()

    depth = str(raw.get("depth") or "standard")
    if depth not in {"light", "standard", "deep"}:
        depth = "standard"

    timeout = raw.get("timeout_seconds")
    try:
        timeout_value = int(timeout) if timeout is not None else None
    except (TypeError, ValueError):
        timeout_value = None

    exclude = raw.get("exclude")
    languages = raw.get("languages")
    return ScanOptions(
        depth=depth,
        timeout_seconds=timeout_value,
        exclude=tuple(str(item)[:120] for item in exclude[:20]) if isinstance(exclude, list) else (),
        languages=tuple(str(item)[:40] for item in languages[:20]) if isinstance(languages, list) else (),
    )


def _job_outcome(kind: str, output: Any) -> tuple[str, str]:
    """A job is only completed when the tool it names actually ran."""
    if kind == "all":
        return "completed", ""
    tool = next((item for item in output.coverage.tools if item.tool == kind), None)
    if tool is None:
        return "failed", f"No result was recorded for {kind}."
    mapping = {
        "ran": "completed",
        "skipped": "skipped",
        "failed": "failed",
        "timeout": "failed",
        "cancelled": "cancelled",
    }
    return mapping.get(tool.status, "failed"), tool.detail


async def run_ai_jobs() -> None:
    """Drain queued AI analyses in this same worker process.

    AI work is claimed after scanner work and never blocks it: a slow or
    unreachable model provider only affects its own job rows.
    """
    try:
        await process_pending(ai_repo, worker_id=settings.worker_id)
    except Exception:  # noqa: BLE001 - a missing AI table must not stop scanning
        traceback.print_exc()


async def run_assessments() -> None:
    """Drain queued AI security assessments.

    Same process and queue discipline as scanners and AI jobs: sources are read
    from storage and a provider failure only fails its own assessment row.
    """
    try:
        await process_assessments(assessment_repo, worker_id=settings.worker_id)
    except Exception:  # noqa: BLE001 - a missing table must not stop scanning
        traceback.print_exc()


async def loop(once: bool = False) -> None:
    repo = ScanRepository()
    # A crashed worker leaves jobs in `running`; the recovery pass puts them back
    # on the queue (or fails them after three attempts) and closes their scans.
    recovery = RecoveryScheduler()
    while True:
        counts = await recovery.tick(force=once)
        if counts and any(value > 0 for value in counts.values()):
            print(f"[worker] recovery {counts}", flush=True)

        jobs = await repo.claim_jobs(settings.worker_id, limit=3)
        for job in jobs:
            try:
                await run_job(repo, job)
            except Exception:  # noqa: BLE001 - a single job must not kill the worker
                traceback.print_exc()
                await repo.finish_job(
                    job["id"],
                    {
                        "status": "failed",
                        "error_message": "Unhandled worker error.",
                        "finished_at": utcnow(),
                    },
                )

        if jobs:
            await asyncio.gather(
                *(finalize(repo, job["scan_id"]) for job in jobs), return_exceptions=True
            )

        await run_ai_jobs()
        await run_assessments()
        try:
            # Workspace AI activation jobs share this loop; a missing table must
            # not stop scanners, so failures are reported and swallowed.
            await WorkspaceAi().process_queued()
        except Exception:  # noqa: BLE001
            traceback.print_exc()

        if once:
            return

        await asyncio.sleep(settings.worker_poll_seconds)


def main() -> None:
    parser = argparse.ArgumentParser(description="VibeCheck scanner worker")
    parser.add_argument("--once", action="store_true", help="claim one batch and exit")
    args = parser.parse_args()
    os.environ.setdefault("WORKER_ID", settings.worker_id)
    asyncio.run(loop(once=args.once))


if __name__ == "__main__":
    main()
