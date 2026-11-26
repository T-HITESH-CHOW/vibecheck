"""AI Deception Security endpoints.

A deception review is a review of a configuration the workspace owner says they
are authorised to assess. The deterministic checks run inline (they are pure
functions over the supplied description); the model pass is a separate, bounded
request that a human has to trigger, and it is stored with its provider, model
and routing decision.

Nothing in this module sends traffic, contacts a decoy, executes a
model-suggested command or widens scope.
"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.ai.registry import models_for, registry as default_registry
from app.deception.review import (
    ConfigurationError,
    analyse,
    coverage,
    deterministic_review,
    normalize_configuration,
)
from app.deception.store import DeceptionRepository, WRITE_ROLES
from app.db import SupabaseError, SupabaseRest, require_member, require_role, workspace_role
from app.repository import utcnow
from app.security import Principal, get_current_user

router = APIRouter()

MIGRATION_HINT = (
    "The deception store is not available. Apply "
    "supabase/migrations/20261118000000_ai_deception_security.sql and retry."
)

REVIEW_TASKS = ("deception_review", "detection_coverage")

MIN_STATEMENT_CHARS = 20


class AuthorizationBody(BaseModel):
    statement: str = ""
    confirmed: bool = False
    confirmed_by: str | None = None


class AssessmentCreate(BaseModel):
    project_id: str
    title: str = Field(default="AI deception security review", max_length=160)
    environment: str = Field(default="", max_length=200)
    configuration: dict[str, Any] = Field(default_factory=dict)
    authorization: AuthorizationBody = Field(default_factory=AuthorizationBody)


class ItemUpdate(BaseModel):
    status: Literal["open", "accepted", "dismissed", "verified", "remediated"]


def get_repo() -> DeceptionRepository:
    return DeceptionRepository()


def _store_error(exc: SupabaseError) -> HTTPException:
    message = (exc.message or "").lower()
    if any(
        token in message
        for token in ("does not exist", "schema cache", "could not find the table", "pgrst", "42p01")
    ):
        return HTTPException(503, MIGRATION_HINT)
    if exc.status_code == 503:
        return HTTPException(503, exc.message)
    return HTTPException(502, "The deception store rejected the request.")


def _authorization_problem(body: AuthorizationBody) -> str | None:
    if not body.confirmed:
        return (
            "Confirm that the workspace owns or is authorised to review the deception "
            "deployment described here."
        )
    if len(body.statement.strip()) < MIN_STATEMENT_CHARS:
        return (
            f"Describe the authorisation in at least {MIN_STATEMENT_CHARS} characters: who owns "
            "the environment and why this review is permitted."
        )
    return None


async def _detail(repo: DeceptionRepository, assessment: dict[str, Any]) -> dict[str, Any]:
    assessment_id = str(assessment["id"])
    try:
        items = await repo.items(assessment_id)
        sessions = await repo.sessions(assessment_id)
    except SupabaseError as exc:
        raise _store_error(exc) from exc
    return {
        "assessment": assessment,
        "items": items,
        "ai_sessions": sessions,
        "classification_note": (
            "Items with origin deterministic follow from the configuration you supplied. Items "
            "with origin ai are a model's interpretation and are hypotheses, never findings. "
            "Nothing here is marked verified without a stored evidence reference."
        ),
    }


@router.get("/v1/ai/deception/status")
async def deception_status(
    principal: Principal = Depends(get_current_user),
) -> dict[str, Any]:
    """Whether the AI layer is configured. Reveals names, never credentials."""
    reg = default_registry()
    tasks = {task: bool(models_for(task, reg)) for task in REVIEW_TASKS}
    return {
        "configured": reg.configured(),
        "tasks": tasks,
        "ai_ready": all(tasks.values()),
        "providers": [provider.name for provider in reg.providers if provider.configured],
        "models": [
            {"provider": model.provider, "model": model.id}
            for model in reg.models()
            if any(task in model.tasks for task in REVIEW_TASKS)
        ],
        "problems": list(reg.problems),
        "detail": (
            "AI analysis is available."
            if all(tasks.values())
            else "No configured model declares both deception tasks. Deterministic review still runs."
        ),
        "deterministic": True,
    }


@router.post(
    "/v1/workspaces/{workspace_id}/deception-assessments",
    status_code=status.HTTP_201_CREATED,
)
async def create_assessment(
    workspace_id: str,
    body: AssessmentCreate,
    principal: Principal = Depends(get_current_user),
    repo: DeceptionRepository = Depends(get_repo),
) -> dict[str, Any]:
    role = await workspace_role(principal.token, workspace_id)
    require_role(role, WRITE_ROLES)

    problem = _authorization_problem(body.authorization)
    if problem:
        raise HTTPException(422, problem)

    db = SupabaseRest(principal.token)
    try:
        projects = await db.select(
            "projects",
            params={
                "id": f"eq.{body.project_id}",
                "workspace_id": f"eq.{workspace_id}",
                "select": "id,workspace_id,name",
                "limit": "1",
            },
        )
    except SupabaseError as exc:
        raise _store_error(exc) from exc
    if not projects:
        raise HTTPException(404, "Project was not found in this workspace.")

    try:
        config = normalize_configuration(body.configuration)
    except ConfigurationError as exc:
        raise HTTPException(422, str(exc)) from exc

    items = deterministic_review(config)
    summary = coverage(config, items)

    try:
        assessment = await repo.create(
            {
                "workspace_id": workspace_id,
                "project_id": body.project_id,
                "title": body.title,
                "status": "reviewed",
                "environment": body.environment or config.environment,
                "scope": {
                    "decoys": len(config.decoys),
                    "controls": len(config.controls),
                    "events": len(config.events),
                    "environment": body.environment or config.environment,
                },
                "authorization": {
                    "statement": body.authorization.statement.strip(),
                    "confirmed": True,
                    "confirmed_by": body.authorization.confirmed_by or principal.email,
                    "confirmed_at": utcnow(),
                },
                "configuration": body.configuration,
                "coverage": summary,
                "requested_by": principal.id,
                "started_at": utcnow(),
                "finished_at": utcnow(),
            }
        )
        await repo.add_items(str(assessment["id"]), workspace_id, items, origin="deterministic")
    except SupabaseError as exc:
        raise _store_error(exc) from exc

    fresh = await repo.get(str(assessment["id"]))
    return await _detail(repo, fresh or assessment)


@router.get("/v1/workspaces/{workspace_id}/deception-assessments")
async def list_assessments(
    workspace_id: str,
    limit: int = Query(20, ge=1, le=100),
    principal: Principal = Depends(get_current_user),
    repo: DeceptionRepository = Depends(get_repo),
) -> dict[str, Any]:
    require_member(await workspace_role(principal.token, workspace_id))
    try:
        rows = await repo.list_workspace(workspace_id, limit)
    except SupabaseError as exc:
        raise _store_error(exc) from exc
    return {"assessments": rows, "limit": limit}


@router.get("/v1/deception-assessments/{assessment_id}")
async def get_assessment(
    assessment_id: str,
    principal: Principal = Depends(get_current_user),
    repo: DeceptionRepository = Depends(get_repo),
) -> dict[str, Any]:
    try:
        assessment = await repo.get(assessment_id)
    except SupabaseError as exc:
        raise _store_error(exc) from exc
    if not assessment:
        raise HTTPException(404, "Assessment was not found.")

    require_member(await workspace_role(principal.token, str(assessment["workspace_id"])))
    return await _detail(repo, assessment)


@router.post("/v1/deception-assessments/{assessment_id}/analyse")
async def analyse_assessment(
    assessment_id: str,
    principal: Principal = Depends(get_current_user),
    repo: DeceptionRepository = Depends(get_repo),
) -> dict[str, Any]:
    """Run the model pass over the stored configuration. Bounded and non-fatal."""
    try:
        assessment = await repo.get(assessment_id)
    except SupabaseError as exc:
        raise _store_error(exc) from exc
    if not assessment:
        raise HTTPException(404, "Assessment was not found.")

    workspace_id = str(assessment["workspace_id"])
    require_role(await workspace_role(principal.token, workspace_id), WRITE_ROLES)

    if str(assessment.get("status")) == "analysing":
        raise HTTPException(409, "This assessment is already running its AI analysis.")

    try:
        config = normalize_configuration(assessment.get("configuration"))
        existing = await repo.items(assessment_id)
    except ConfigurationError as exc:
        raise HTTPException(422, str(exc)) from exc
    except SupabaseError as exc:
        raise _store_error(exc) from exc

    deterministic = [item for item in existing if item.get("origin") == "deterministic"]
    await repo.update(assessment_id, {"status": "analysing", "error_message": None})

    result = await analyse(config, deterministic)
    try:
        await repo.add_sessions(assessment_id, workspace_id, result["sessions"])
        await repo.add_items(assessment_id, workspace_id, result["items"], origin="ai")
    except SupabaseError as exc:
        await repo.update(
            assessment_id,
            {"status": "failed", "error_message": "The deception store rejected the AI results."},
        )
        raise _store_error(exc) from exc

    if result["completed"]:
        new_status = "completed"
        error_message = None
    elif result["skipped"]:
        new_status = "reviewed"
        error_message = (
            "AI analysis did not run: no configured model declares both deception tasks. "
            "Deterministic results are unaffected."
        )
    else:
        new_status = "failed"
        error_message = "AI analysis failed for every task. Deterministic results are unaffected."

    await repo.update(
        assessment_id,
        {"status": new_status, "error_message": error_message},
    )

    fresh = await repo.get(assessment_id)
    detail = await _detail(repo, fresh or assessment)
    detail["analysis"] = {
        "completed": result["completed"],
        "skipped": result["skipped"],
        "failed": result["failed"],
        "insufficient": result["insufficient"],
    }
    if new_status == "reviewed":
        raise HTTPException(503, error_message)
    return detail


@router.patch("/v1/deception-assessments/{assessment_id}/items/{item_id}")
async def update_item(
    assessment_id: str,
    item_id: str,
    body: ItemUpdate,
    principal: Principal = Depends(get_current_user),
    repo: DeceptionRepository = Depends(get_repo),
) -> dict[str, Any]:
    """Human triage. Verification needs evidence; the API will not fake it."""
    try:
        assessment = await repo.get(assessment_id)
        items = await repo.items(assessment_id)
    except SupabaseError as exc:
        raise _store_error(exc) from exc
    if not assessment:
        raise HTTPException(404, "Assessment was not found.")

    require_role(await workspace_role(principal.token, str(assessment["workspace_id"])), WRITE_ROLES)

    item = next((row for row in items if str(row.get("id")) == item_id), None)
    if item is None:
        raise HTTPException(404, "Assessment item was not found.")

    if body.status == "verified" and item.get("classification") == "ai_hypothesis":
        raise HTTPException(
            409,
            "An AI hypothesis cannot be marked verified. Close the gap it describes, attach the "
            "control's evidence and re-run the review instead.",
        )
    if body.status == "verified" and not (item.get("evidence_refs") or []):
        raise HTTPException(
            409,
            "This item cites no evidence, so it cannot be marked verified. Attach an evidence "
            "reference and re-run the review.",
        )

    try:
        updated = await repo.set_item_status(item_id, body.status)
    except SupabaseError as exc:
        raise _store_error(exc) from exc
    return {"item": updated or item}
