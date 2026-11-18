"""AI orchestration endpoints.

Provider credentials never leave the process: `/v1/ai/status` reports whether a
key is set, not the key. Every job endpoint re-checks workspace membership with
the caller's own JWT before touching a service-role row.
"""

from __future__ import annotations

import time
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.ai.jobs import WRITE_ROLES, AiJobRepository
from app.ai.registry import TASKS, ModelSpec, Registry, registry as get_registry
from app.ai.routing import routing_table
from app.db import SupabaseError, SupabaseRest, require_member, require_role, workspace_role
from app.security import Principal, get_current_user

router = APIRouter()

MIGRATION_HINT = (
    "The AI job store is not available. Apply "
    "supabase/migrations/20261116000000_ai_analysis_jobs.sql and retry."
)

_HEALTH_TTL = 60
_health_cache: dict[str, Any] = {"at": 0.0, "payload": None}


class AiJobCreate(BaseModel):
    task: Literal[
        "finding_explanation",
        "finding_correlation",
        "code_review",
        "remediation",
        "report_generation",
        "executive_summary",
    ] = Field(default="finding_explanation")


def get_ai_repo() -> AiJobRepository:
    return AiJobRepository()


def _job_store_error(exc: SupabaseError) -> HTTPException:
    """Turn a persistence failure into an answer the operator can act on."""
    message = (exc.message or "").lower()
    if any(
        token in message
        for token in (
            "does not exist",
            "schema cache",
            "could not find the table",
            "relation",
            "pgrst",
            "42p01",
        )
    ):
        return HTTPException(503, MIGRATION_HINT)
    if exc.status_code == 503:
        # The backend itself is misconfigured (for example no service-role key),
        # which is a different problem from a rejected request.
        return HTTPException(503, exc.message)
    return HTTPException(502, "The AI job store rejected the request.")


def _public_model(reg: Registry, provider: str, model: str) -> dict[str, Any] | None:
    spec: ModelSpec | None = reg.find(f"{provider}/{model}")
    return spec.as_public() if spec else None


@router.get("/v1/ai/status")
async def ai_status(principal: Principal = Depends(get_current_user)) -> dict[str, Any]:
    """Providers, declared models and the routing table. No credentials."""
    del principal
    reg = get_registry()
    return {
        "registry": reg.as_public(),
        "routing": routing_table(reg),
    }


@router.get("/v1/ai/health")
async def ai_health(
    refresh: bool = Query(False),
    principal: Principal = Depends(get_current_user),
) -> dict[str, Any]:
    """Probe each configured provider's model list. Cached for a minute."""
    del principal
    now = time.time()
    if not refresh and _health_cache["payload"] and now - _health_cache["at"] < _HEALTH_TTL:
        return _health_cache["payload"]

    from app.ai.gateway import list_models

    reg = get_registry()
    results: list[dict[str, Any]] = []
    for provider in reg.providers:
        if not provider.configured:
            results.append(
                {
                    "provider": provider.name,
                    "configured": False,
                    "reachable": None,
                    "models": [],
                    "detail": "No credential is stored for this provider.",
                }
            )
            continue
        probe = await list_models(provider)
        declared = {model.id for model in provider.models}
        discovered = probe.get("models") or []
        results.append(
            {
                "provider": provider.name,
                "configured": True,
                "reachable": probe.get("reachable"),
                "models": discovered,
                "declared_not_served": sorted(declared - set(discovered)) if discovered else [],
                "served_not_declared": sorted(set(discovered) - declared)[:20] if discovered else [],
                "detail": probe.get("detail"),
            }
        )

    payload = {"providers": results, "problems": list(reg.problems)}
    _health_cache.update({"at": now, "payload": payload})
    return payload


@router.post(
    "/v1/workspaces/{workspace_id}/findings/{finding_id}/ai-jobs",
    status_code=status.HTTP_202_ACCEPTED,
)
async def create_ai_job(
    workspace_id: str,
    finding_id: str,
    body: AiJobCreate,
    principal: Principal = Depends(get_current_user),
    repo: AiJobRepository = Depends(get_ai_repo),
) -> dict[str, Any]:
    """Queue an analysis. Returns as soon as the row exists — never waits for a model."""
    role = await workspace_role(principal.token, workspace_id)
    require_role(role, WRITE_ROLES)

    if body.task not in TASKS:
        raise HTTPException(422, f"Unsupported task {body.task!r}.")

    db = SupabaseRest(principal.token)  # RLS scopes the read to this workspace
    rows = await db.select(
        "findings",
        params={
            "id": f"eq.{finding_id}",
            "workspace_id": f"eq.{workspace_id}",
            "select": "id,project_id,workspace_id",
            "limit": "1",
        },
    )
    if not rows:
        raise HTTPException(404, "Finding was not found in this workspace.")

    finding = rows[0]
    try:
        job = await repo.create(
            {
                "workspace_id": workspace_id,
                "project_id": finding["project_id"],
                "finding_id": finding["id"],
                "task": body.task,
                "status": "queued",
                "requested_by": principal.id,
            }
        )
    except SupabaseError as exc:
        raise _job_store_error(exc) from exc

    return {"job": job}


@router.get("/v1/workspaces/{workspace_id}/ai-jobs")
async def list_ai_jobs(
    workspace_id: str,
    limit: int = Query(20, ge=1, le=100),
    principal: Principal = Depends(get_current_user),
    repo: AiJobRepository = Depends(get_ai_repo),
) -> dict[str, Any]:
    role = await workspace_role(principal.token, workspace_id)
    require_member(role)
    try:
        jobs = await repo.list_workspace(workspace_id, limit)
    except SupabaseError as exc:
        raise _job_store_error(exc) from exc
    return {"jobs": jobs, "limit": limit}


@router.get("/v1/ai/jobs/{job_id}")
async def get_ai_job(
    job_id: str,
    principal: Principal = Depends(get_current_user),
    repo: AiJobRepository = Depends(get_ai_repo),
) -> dict[str, Any]:
    try:
        job = await repo.get(job_id)
    except SupabaseError as exc:
        raise _job_store_error(exc) from exc
    if not job:
        raise HTTPException(404, "AI job was not found.")

    role = await workspace_role(principal.token, str(job["workspace_id"]))
    require_member(role)
    return {"job": job}


@router.post("/v1/ai/jobs/{job_id}/cancel")
async def cancel_ai_job(
    job_id: str,
    principal: Principal = Depends(get_current_user),
    repo: AiJobRepository = Depends(get_ai_repo),
) -> dict[str, Any]:
    try:
        job = await repo.get(job_id)
    except SupabaseError as exc:
        raise _job_store_error(exc) from exc
    if not job:
        raise HTTPException(404, "AI job was not found.")

    role = await workspace_role(principal.token, str(job["workspace_id"]))
    require_role(role, WRITE_ROLES)

    if job.get("status") in {"completed", "failed", "cancelled"}:
        return {"job": job, "cancelled": False, "detail": "The job already finished."}

    cancelled = await repo.cancel_if_open(job_id)
    fresh = await repo.get(job_id)
    return {
        "job": fresh,
        "cancelled": cancelled is not None,
        "detail": (
            "Cancelled before it started."
            if cancelled is not None
            else "The job is running; its result is discarded when it returns."
        ),
    }


@router.get("/v1/workspaces/{workspace_id}/ai-usage")
async def ai_usage(
    workspace_id: str,
    principal: Principal = Depends(get_current_user),
    repo: AiJobRepository = Depends(get_ai_repo),
) -> dict[str, Any]:
    role = await workspace_role(principal.token, workspace_id)
    require_member(role)
    try:
        usage = await repo.usage(workspace_id)
    except SupabaseError as exc:
        raise _job_store_error(exc) from exc
    return {**usage, "workspace_id": workspace_id, "cost_note": (
        "Cost is only computed for models whose deployment supplies per-token prices."
    )}
