"""Assessment orchestration, executed by the existing scanner worker.

Order matters:

1. load the pinned source snapshot (no network);
2. build the deterministic architecture profile;
3. record review focus and correlate stored scanner findings (confirmed evidence);
4. optionally ask OmniRoute for design observations (hypotheses only);
5. optionally run authorised, non-destructive validation (needs human approval);
6. summarise and finish.

The snapshot is read from storage, never from a live URL. Validation is the
only step that sends traffic, and it is skipped unless a human approved it.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any, Awaitable, Callable

from app.ai.registry import Registry
from app.assistant import ai_review, validation
from app.assistant.review import (
    CLASSIFICATIONS,
    ArchitectureProfile,
    build_profile,
    finding_groups,
    normalize_paths,
    review_focus,
)
from app.assistant.store import AssessmentRepository
from app.config import settings
from app.repository import utcnow
from app.storage import ArchiveError, cleanup, read_source, safe_extract, work_directory

SnapshotLoader = Callable[[dict[str, Any]], "SourceSnapshot"]


class SourceSnapshot:
    """A read-only view of a stored archive."""

    def __init__(self, paths: list[str], reader: Callable[[str], str | None], cleanup: Callable[[], None] | None = None) -> None:
        self.paths = paths
        self.reader = reader
        self._cleanup = cleanup

    def close(self) -> None:
        if self._cleanup is not None:
            self._cleanup()

    @property
    def kind(self) -> str:
        return "zip"


def _manifests(snapshot: SourceSnapshot) -> dict[str, str]:
    found: dict[str, str] = {}
    for path in snapshot.paths:
        name = path.rsplit("/", 1)[-1]
        if name in {
            "package.json",
            "requirements.txt",
            "pyproject.toml",
            "go.mod",
            "pom.xml",
            "Gemfile",
            "composer.json",
        } and name not in found:
            content = snapshot.reader(path) or ""
            if content:
                found[name] = content[:20000]
    return found


def load_archive_snapshot(storage_path: str) -> SourceSnapshot:
    """Extract a stored archive into a temporary directory for this assessment."""
    data = read_source(storage_path)
    tmp = work_directory()
    root = Path(tmp.name) / "assessment"
    safe_extract(data, root)
    paths = normalize_paths(
        str(item.relative_to(root)).replace("\\", "/")
        for item in root.rglob("*")
        if item.is_file()
    )

    def reader(path: str) -> str | None:
        candidate = root / path
        try:
            resolved = candidate.resolve()
            resolved.relative_to(root.resolve())
        except (OSError, ValueError):
            return None
        if not resolved.is_file():
            return None
        try:
            return resolved.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    return SourceSnapshot(paths, reader, cleanup=lambda: cleanup(tmp.name))


async def execute(
    assessment: dict[str, Any],
    repo: AssessmentRepository,
    *,
    reg: Registry | None = None,
    transport: Any = None,
    snapshot_loader: SnapshotLoader | None = None,
    validation_runner: Callable[..., Awaitable[dict[str, Any]]] = validation.run,
) -> dict[str, Any]:
    """Run one claimed assessment to a terminal state. Never raises."""
    assessment_id = str(assessment.get("id"))
    workspace_id = str(assessment.get("workspace_id"))
    loader = snapshot_loader or _default_loader

    async def cancelled() -> bool:
        return await repo.status(assessment_id) == "cancelled"

    try:
        await repo.update(
            assessment_id,
            {
                "status": "running",
                "started_at": utcnow(),
                "progress": {"stage": "loading_source", "percent": 5},
            },
        )

        project = await repo.project(str(assessment.get("project_id")))
        if not project or str(project.get("workspace_id")) != workspace_id:
            await _fail(repo, assessment_id, "The project is no longer in this workspace.")
            return {"status": "failed", "detail": "project missing"}

        scope_raw = dict(assessment.get("scope") or {})
        authorization = dict(assessment.get("authorization") or {})
        try:
            if scope_raw.get("targets"):
                scope = validation.parse_scope(scope_raw)
            else:
                # No validation was requested: a review of stored source needs no target.
                scope = validation.Scope(
                    targets=(),
                    allowed_paths=("/",),
                    max_requests=1,
                    timeout_seconds=validation.DEFAULT_TIMEOUT_SECONDS,
                )
        except validation.ScopeError as exc:
            await _fail(repo, assessment_id, f"Scope is invalid: {exc.message}")
            return {"status": "failed", "detail": "invalid scope"}
        if authorization.get("approved_by"):
            scope = dataclasses.replace(scope, approved=True)

        source = await _load_source_row(repo, assessment)
        if source is None:
            await repo.update(
                assessment_id,
                {
                    "status": "completed",
                    "progress": {"stage": "done", "percent": 100},
                    "summary": {
                        "note": "No stored source snapshot exists for this project.",
                        "items": 0,
                    },
                    "error_message": None,
                    "finished_at": utcnow(),
                },
            )
            return {"status": "completed", "detail": "no source"}

        snapshot = loader(source)
        try:
            profile = build_profile(
                snapshot.paths,
                manifests=_manifests(snapshot),
                source_kind=snapshot.kind,
            )
            await repo.update(
                assessment_id,
                {
                    "progress": {
                        "stage": "profiling",
                        "percent": 25,
                        "files": profile.file_count,
                    },
                    "summary": {"profile": profile.public()},
                },
            )

            findings = await repo.findings(str(assessment.get("project_id")))
            deterministic: list[dict[str, Any]] = finding_groups(findings) + review_focus(profile)
            await repo.add_items(assessment_id, workspace_id, deterministic)
            await repo.update(
                assessment_id,
                {"progress": {"stage": "reviewing", "percent": 45, "items": len(deterministic)}},
            )

            ai_summary: dict[str, Any] = {"status": "disabled"}
            ai_items = 0
            if assessment.get("ai_enabled", True):
                review = await ai_review.review(
                    profile,
                    [c for c in profile.categories if c["match_count"]],
                    snapshot.reader,
                    reg=reg,
                    transport=transport,
                    is_cancelled=cancelled,
                )
                ai_items = await repo.add_items(assessment_id, workspace_id, review["items"])
                ai_summary = {
                    "status": "completed" if review["completed"] else "unavailable",
                    "completed": review["completed"],
                    "skipped": review["skipped"],
                    "failed": review["failed"],
                    "items": ai_items,
                    "reasons": [
                        {"category": result["category"], "reason": result.get("reason")}
                        for result in review["results"]
                        if result["status"] in {"skipped", "failed"}
                    ][:8],
                }
                usage = [
                    {
                        "provider": result.get("provider"),
                        "model": result.get("model"),
                        "latency_ms": result.get("latency_ms"),
                        "usage": result.get("usage"),
                    }
                    for result in review["results"]
                    if result["status"] == "completed"
                ]
                ai_summary["calls"] = usage
                await repo.update(
                    assessment_id,
                    {
                        "progress": {"stage": "reviewing", "percent": 70, "items": len(deterministic) + ai_items},
                        "summary": {"profile": profile.public(), "ai": ai_summary},
                    },
                )

            validation_summary: dict[str, Any] = {"status": "not_requested"}
            if scope.targets:
                if await cancelled():
                    return await _finish_cancelled(repo, assessment_id)
                outcome = await validation_runner(scope, authorization, is_cancelled=cancelled)
                audit_rows = list(outcome.get("requests") or []) + list(outcome.get("refused") or [])
                if audit_rows:
                    await repo.add_validations(assessment_id, workspace_id, audit_rows)
                live_items = validation.observations(outcome.get("requests") or [])
                if live_items:
                    await repo.add_items(assessment_id, workspace_id, live_items)
                validation_summary = {
                    "status": outcome.get("status"),
                    "reason": outcome.get("reason"),
                    "requests": len(outcome.get("requests") or []),
                    "refused": len(outcome.get("refused") or []),
                    "observations": len(live_items),
                }

            if await cancelled():
                return await _finish_cancelled(repo, assessment_id)

            all_items = await repo.items(assessment_id)
            counts: dict[str, int] = {key: 0 for key in CLASSIFICATIONS}
            for item in all_items:
                key = str(item.get("classification") or "")
                if key in counts:
                    counts[key] += 1

            await repo.update(
                assessment_id,
                {
                    "status": "completed",
                    "progress": {"stage": "done", "percent": 100},
                    "summary": {
                        "profile": profile.public(),
                        "counts": counts,
                        "ai": ai_summary,
                        "validation": validation_summary,
                        "findings_considered": len(findings),
                        "note": (
                            "Design observations and model output are hypotheses. Only scanner "
                            "findings and live observations carry evidence."
                        ),
                    },
                    "error_message": None,
                    "finished_at": utcnow(),
                },
            )
            return {"status": "completed", "items": len(all_items)}
        finally:
            snapshot.close()

    except ArchiveError as exc:
        await _fail(repo, assessment_id, exc.message)
        return {"status": "failed", "detail": "archive"}
    except Exception as exc:  # noqa: BLE001 - an assessment must reach a terminal state
        try:
            await _fail(repo, assessment_id, f"Assessment failed: {type(exc).__name__}.")
        except Exception:  # noqa: BLE001 - persistence failure must not crash the worker
            pass
        return {"status": "failed", "detail": type(exc).__name__}


def _default_loader(source: dict[str, Any]) -> SourceSnapshot:
    path = str(source.get("storage_path") or "")
    if not path:
        raise ArchiveError("No stored source archive for this project.")
    return load_archive_snapshot(path)


async def _load_source_row(
    repo: AssessmentRepository, assessment: dict[str, Any]
) -> dict[str, Any] | None:
    source_id = assessment.get("source_id")
    if source_id:
        row = await repo.source(str(source_id))
        if row and str(row.get("project_id")) == str(assessment.get("project_id")):
            return row
        return None
    return await repo.latest_source(str(assessment.get("project_id")))


async def _finish_cancelled(repo: AssessmentRepository, assessment_id: str) -> dict[str, Any]:
    await repo.update(assessment_id, {"status": "cancelled", "finished_at": utcnow()})
    return {"status": "cancelled", "detail": "cancelled mid-run"}


async def _fail(repo: AssessmentRepository, assessment_id: str, message: str) -> None:
    await repo.update(
        assessment_id,
        {"status": "failed", "error_message": message, "finished_at": utcnow()},
    )


async def process_pending(
    repo: AssessmentRepository,
    *,
    worker_id: str,
    limit: int | None = None,
    reg: Registry | None = None,
    transport: Any = None,
    snapshot_loader: SnapshotLoader | None = None,
) -> list[dict[str, Any]]:
    """Claim and run up to ``limit`` queued assessments."""
    batch = limit if limit is not None else settings.ai_jobs_per_poll
    if batch <= 0:
        return []
    rows = await repo.claim(worker_id, batch)
    if not rows:
        return []

    results: list[dict[str, Any]] = []
    for row in rows:
        results.append(
            await execute(
                row,
                repo,
                reg=reg,
                transport=transport,
                snapshot_loader=snapshot_loader,
            )
        )
    return results


__all__ = [
    "SourceSnapshot",
    "execute",
    "load_archive_snapshot",
    "process_pending",
]
