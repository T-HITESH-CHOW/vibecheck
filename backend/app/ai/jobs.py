"""Persistent AI analysis jobs.

Jobs live in `ai_analysis_jobs` and are claimed by the same worker process that
runs scanners (see app/worker.py), so no new infrastructure is required. The
worker claims with `claim_ai_jobs` (FOR UPDATE SKIP LOCKED), which keeps two
workers from running the same analysis.

A job row records the routing decision, every provider attempt, token usage and
cost when the deployment supplied prices. Status is the only source of truth:
nothing reports an analysis as complete until this row says so.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

from app.ai import gateway
from app.ai.analysis import (
    PROMPT_VERSION,
    build_finding_payload,
    system_prompt,
    validate_output,
)
from app.ai.registry import TASKS, Registry, registry as default_registry
from app.ai.routing import parse_overrides, plan_task
from app.config import settings
from app.db import SupabaseRest
from app.repository import utcnow

TABLE = "ai_analysis_jobs"

WRITE_ROLES = ("owner", "admin", "analyst", "developer")


class AiJobRepository:
    """Service-role persistence for AI jobs.

    The API only reaches these methods after checking workspace membership with
    the caller's own JWT; the worker is trusted by construction.
    """

    def __init__(self, db: SupabaseRest | None = None) -> None:
        self._db = db or SupabaseRest(service=True)

    async def create(self, values: dict[str, Any]) -> dict[str, Any]:
        rows = await self._db.insert(TABLE, values)
        return rows[0] if isinstance(rows, list) else rows

    async def get(self, job_id: str) -> dict[str, Any] | None:
        rows = await self._db.select(
            TABLE, params={"id": f"eq.{job_id}", "select": "*", "limit": "1"}
        )
        return rows[0] if rows else None

    async def list_workspace(self, workspace_id: str, limit: int = 20) -> list[dict[str, Any]]:
        return await self._db.select(
            TABLE,
            params={
                "workspace_id": f"eq.{workspace_id}",
                "select": "id,workspace_id,project_id,finding_id,task,status,attempts,provider,model,"
                "latency_ms,prompt_tokens,completion_tokens,cost_usd,error_message,created_at,"
                "started_at,finished_at,result,routing,attempts_log",
                "order": "created_at.desc",
                "limit": str(max(1, min(limit, 100))),
            },
        )

    async def claim(self, worker_id: str, limit: int) -> list[dict[str, Any]]:
        rows = await self._db.rpc(
            "claim_ai_jobs", {"p_worker": worker_id, "p_limit": limit}
        )
        if isinstance(rows, dict):
            return [rows]
        return rows or []

    async def update(self, job_id: str, values: dict[str, Any]) -> None:
        await self._db.update(TABLE, values, params={"id": f"eq.{job_id}"})

    async def cancel_if_open(self, job_id: str) -> dict[str, Any] | None:
        """Cancel a queued job. A running job is cancelled by the worker's check."""
        rows = await self._db.update(
            TABLE,
            {"status": "cancelled", "finished_at": utcnow()},
            params={"id": f"eq.{job_id}", "status": "eq.queued"},
        )
        if isinstance(rows, list) and rows:
            return rows[0]
        return None

    async def usage(self, workspace_id: str) -> dict[str, Any]:
        rows = await self._db.select(
            TABLE,
            params={
                "workspace_id": f"eq.{workspace_id}",
                "status": "eq.completed",
                "select": "provider,model,latency_ms,prompt_tokens,completion_tokens,cost_usd,created_at",
                "order": "created_at.desc",
                "limit": "200",
            },
        )
        totals = {
            "jobs": len(rows),
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "cost_usd": 0.0,
            "cost_known": False,
            "latency_ms_sum": 0,
            "latency_samples": 0,
        }
        by_model: dict[str, dict[str, Any]] = {}
        for row in rows:
            prompt = int(row.get("prompt_tokens") or 0)
            completion = int(row.get("completion_tokens") or 0)
            totals["prompt_tokens"] += prompt
            totals["completion_tokens"] += completion
            latency = row.get("latency_ms")
            if isinstance(latency, int) and latency > 0:
                totals["latency_ms_sum"] += latency
                totals["latency_samples"] += 1
            cost = row.get("cost_usd")
            if cost is not None:
                totals["cost_known"] = True
                totals["cost_usd"] += float(cost)

            key = f"{row.get('provider')}/{row.get('model')}"
            bucket = by_model.setdefault(
                key,
                {
                    "provider": row.get("provider"),
                    "model": row.get("model"),
                    "jobs": 0,
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "cost_usd": 0.0,
                    "latency_ms_avg": 0,
                },
            )
            bucket["jobs"] += 1
            bucket["prompt_tokens"] += prompt
            bucket["completion_tokens"] += completion
            if cost is not None:
                bucket["cost_usd"] += float(cost)
            if isinstance(latency, int) and latency > 0:
                previous = bucket["latency_ms_avg"]
                bucket["latency_ms_avg"] = round(
                    (previous * (bucket["jobs"] - 1) + latency) / bucket["jobs"]
                )

        totals["latency_ms_avg"] = (
            round(totals["latency_ms_sum"] / totals["latency_samples"])
            if totals["latency_samples"]
            else None
        )
        totals.pop("latency_ms_sum", None)
        totals.pop("latency_samples", None)
        totals["cost_usd"] = round(totals["cost_usd"], 6) if totals["cost_known"] else None
        return {"totals": totals, "by_model": list(by_model.values())}

    # ---------------------------------------------------------------- context
    async def finding(self, finding_id: str) -> dict[str, Any] | None:
        rows = await self._db.select(
            "findings", params={"id": f"eq.{finding_id}", "select": "*", "limit": "1"}
        )
        return rows[0] if rows else None

    async def evidence(self, finding_id: str) -> list[dict[str, Any]]:
        return await self._db.select(
            "finding_evidence",
            params={
                "finding_id": f"eq.{finding_id}",
                "select": "id,kind,file_path,line_start,snippet",
                "limit": "10",
            },
        )

    async def siblings(self, project_id: str, finding_id: str) -> list[dict[str, Any]]:
        rows = await self._db.select(
            "findings",
            params={
                "project_id": f"eq.{project_id}",
                "id": f"neq.{finding_id}",
                "select": "id,title,severity,scanner,file_path,category",
                "order": "created_at.desc",
                "limit": "25",
            },
        )
        return rows


def _cost_for(reg: Registry, provider: str, model: str, usage: dict[str, int]) -> float | None:
    spec = reg.find(f"{provider}/{model}")
    if spec is None:
        return None
    return spec.cost_usd(
        usage.get("prompt_tokens", 0), usage.get("completion_tokens", 0)
    )


async def execute(job: dict[str, Any], repo: AiJobRepository, *, reg: Registry | None = None,
                  transport: Any = None) -> dict[str, Any]:
    """Run one claimed job to a terminal state. Never raises."""
    reg = reg or default_registry()
    job_id = str(job["id"])
    task = str(job.get("task") or "")
    started_update = {"status": "running", "started_at": utcnow()}

    try:
        await repo.update(job_id, started_update)

        if task not in TASKS:
            await repo.update(
                job_id,
                {
                    "status": "failed",
                    "error_message": f"Unsupported task {task!r}.",
                    "finished_at": utcnow(),
                },
            )
            return {"status": "failed", "detail": "unsupported task"}

        finding = await repo.finding(str(job.get("finding_id")))
        if not finding or str(finding.get("workspace_id")) != str(job.get("workspace_id")):
            await repo.update(
                job_id,
                {
                    "status": "failed",
                    "error_message": "The finding is no longer in this workspace.",
                    "finished_at": utcnow(),
                },
            )
            return {"status": "failed", "detail": "finding missing"}

        evidence = await repo.evidence(str(finding["id"]))
        siblings = await repo.siblings(str(finding.get("project_id")), str(finding["id"]))
        payload = build_finding_payload(finding, evidence, siblings=siblings)

        overrides, problems = parse_overrides()
        plan = plan_task(task, reg=reg, overrides=overrides, problems=problems)
        if not plan.available:
            await repo.update(
                job_id,
                {
                    "status": "failed",
                    "error_message": "; ".join(plan.problems) or "No model is routed for this task.",
                    "routing": plan.as_public(),
                    "finished_at": utcnow(),
                },
            )
            return {"status": "failed", "detail": "no routed model"}

        try:
            outcome = await asyncio.wait_for(
                gateway.route_and_complete(
                    plan,
                    reg,
                    system=system_prompt(task),
                    user=json.dumps(payload),
                    max_tokens=settings.ai_max_tokens,
                    transport=transport,
                ),
                timeout=settings.ai_job_timeout_seconds,
            )
        except asyncio.TimeoutError:
            await repo.update(
                job_id,
                {
                    "status": "failed",
                    "error_message": "The AI provider did not answer before the job deadline.",
                    "routing": plan.as_public(),
                    "finished_at": utcnow(),
                },
            )
            return {"status": "failed", "detail": "timeout"}

        attempts = [attempt.as_public() for attempt in outcome.attempts]

        if not outcome.ok:
            await repo.update(
                job_id,
                {
                    "status": "failed",
                    "error_message": outcome.degraded_reason or "No provider produced an answer.",
                    "routing": plan.as_public(),
                    "attempts_log": attempts,
                    "finished_at": utcnow(),
                },
            )
            return {"status": "failed", "detail": outcome.degraded_reason}

        completion = outcome.completion
        assert completion is not None

        evidence_ids = {str(row.get("id")) for row in evidence if row.get("id")}
        finding_ids = {str(finding.get("id"))}
        finding_ids.update(
            str(row.get("id")) for row in siblings if row.get("id")
        )

        try:
            result = validate_output(
                task,
                completion.text,
                evidence_ids=evidence_ids,
                finding_ids=finding_ids,
            )
        except ValueError as exc:
            await repo.update(
                job_id,
                {
                    "status": "failed",
                    "error_message": f"The model answer was rejected: {exc}",
                    "routing": plan.as_public(),
                    "attempts_log": attempts,
                    "provider": completion.provider,
                    "model": completion.model,
                    "finished_at": utcnow(),
                },
            )
            return {"status": "failed", "detail": "invalid model output"}

        usage = completion.usage
        cost = _cost_for(reg, completion.provider, completion.model, usage)
        result.update(
            {
                "provider": completion.provider,
                "model": completion.model,
                "latency_ms": completion.latency_ms,
                "prompt_tokens": usage.get("prompt_tokens"),
                "completion_tokens": usage.get("completion_tokens"),
                "attempts": attempts,
                "routing": {"strategy": plan.strategy, "task": task},
            }
        )

        fresh = await repo.get(job_id)
        if fresh and fresh.get("status") == "cancelled":
            return {"status": "cancelled", "detail": "cancelled before completion"}

        await repo.update(
            job_id,
            {
                "status": "completed",
                "result": result,
                "provider": completion.provider,
                "model": completion.model,
                "latency_ms": completion.latency_ms,
                "prompt_tokens": usage.get("prompt_tokens"),
                "completion_tokens": usage.get("completion_tokens"),
                "cost_usd": cost,
                "attempts_log": attempts,
                "routing": plan.as_public(),
                "error_message": None,
                "finished_at": utcnow(),
            },
        )
        return {"status": "completed", "provider": completion.provider, "model": completion.model}

    except Exception as exc:  # noqa: BLE001 - a job must reach a terminal state
        try:
            await repo.update(
                job_id,
                {
                    "status": "failed",
                    "error_message": f"AI job failed: {type(exc).__name__}.",
                    "finished_at": utcnow(),
                },
            )
        except Exception:  # noqa: BLE001 - persistence failure must not crash the worker
            pass
        return {"status": "failed", "detail": type(exc).__name__}


async def process_pending(
    repo: AiJobRepository,
    *,
    worker_id: str,
    limit: int | None = None,
    reg: Registry | None = None,
    transport: Any = None,
) -> list[dict[str, Any]]:
    """Claim and run up to `limit` jobs with bounded concurrency."""
    batch = limit if limit is not None else settings.ai_jobs_per_poll
    if batch <= 0:
        return []
    jobs = await repo.claim(worker_id, batch)
    if not jobs:
        return []

    semaphore = asyncio.Semaphore(max(1, batch))

    async def guarded(job: dict[str, Any]) -> dict[str, Any]:
        async with semaphore:
            return await execute(job, repo, reg=reg, transport=transport)

    return list(await asyncio.gather(*(guarded(job) for job in jobs)))


__all__ = [
    "AiJobRepository",
    "PROMPT_VERSION",
    "WRITE_ROLES",
    "execute",
    "process_pending",
]
