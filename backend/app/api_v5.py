"""AI security assessment endpoints.

Authorisation is checked twice: the caller must be a workspace member (write
role for anything that changes state) with their own JWT, and the service-role
row is only touched after that check. Validation is a separate, explicit human
approval step — queuing never sends traffic by itself.
"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.assistant import validation
from app.assistant.store import WRITE_ROLES, AssessmentRepository
from app.db import SupabaseError, SupabaseRest, require_member, require_role, workspace_role
from app.quota import ScanQuota
from app.security import Principal, get_current_user

router = APIRouter()

MIGRATION_HINT = (
    "The assessment store is not available. Apply "
    "supabase/migrations/20261117000000_ai_security_assessments.sql and retry."
)

APPROVABLE_STATUSES = {"queued", "awaiting_approval"}


class ScopeBody(BaseModel):
    targets: list[str] = Field(default_factory=list, max_length=5)
    allowed_paths: list[str] = Field(default_factory=lambda: ["/"], max_length=10)
    max_requests: int = Field(default=validation.DEFAULT_MAX_REQUESTS, ge=1, le=validation.MAX_REQUESTS_LIMIT)
    timeout_seconds: float = Field(default=validation.DEFAULT_TIMEOUT_SECONDS, ge=1, le=validation.MAX_TIMEOUT_SECONDS)


class AuthorizationBody(BaseModel):
    statement: str = ""
    confirmed: bool = False
    confirmed_by: str | None = None


class AssessmentCreate(BaseModel):
    project_id: str
    source_id: str | None = None
    title: str = Field(default="AI security assessment", max_length=160)
    ai_enabled: bool = True
    request_validation: bool = False
    # Client-generated idempotency key, so a retried submission does not consume
    # a second free scan.
    request_id: str | None = Field(default=None, min_length=8, max_length=64)
    scope: ScopeBody = Field(default_factory=ScopeBody)
    authorization: AuthorizationBody = Field(default_factory=AuthorizationBody)


class ItemUpdate(BaseModel):
    status: Literal["open", "accepted", "dismissed", "verified", "remediated"]


def get_assessment_repo() -> AssessmentRepository:
    return AssessmentRepository()


def get_scan_quota() -> ScanQuota:
    """Overridden in tests; the real counter lives in PostgreSQL."""
    return ScanQuota()


def _store_error(exc: SupabaseError) -> HTTPException:
    message = (exc.message or "").lower()
    if any(
        token in message
        for token in ("does not exist", "schema cache", "could not find the table", "pgrst", "42p01")
    ):
        return HTTPException(503, MIGRATION_HINT)
    if exc.status_code == 503:
        return HTTPException(503, exc.message)
    return HTTPException(502, "The assessment store rejected the request.")


@router.post(
    "/v1/workspaces/{workspace_id}/security-assessments",
    status_code=status.HTTP_202_ACCEPTED,
)
async def create_assessment(
    workspace_id: str,
    body: AssessmentCreate,
    principal: Principal = Depends(get_current_user),
    repo: AssessmentRepository = Depends(get_assessment_repo),
    quota: ScanQuota = Depends(get_scan_quota),
) -> dict[str, Any]:
    role = await workspace_role(principal.token, workspace_id)
    require_role(role, WRITE_ROLES)

    db = SupabaseRest(principal.token)
    rows = await db.select(
        "projects",
        params={
            "id": f"eq.{body.project_id}",
            "workspace_id": f"eq.{workspace_id}",
            "select": "id,workspace_id,name",
            "limit": "1",
        },
    )
    if not rows:
        raise HTTPException(404, "Project was not found in this workspace.")

    targets = [target for target in body.scope.targets if str(target).strip()]
    if targets:
        try:
            scope = validation.parse_scope(
                {
                    "targets": targets,
                    "allowed_paths": body.scope.allowed_paths,
                    "max_requests": body.scope.max_requests,
                    "timeout_seconds": body.scope.timeout_seconds,
                }
            )
        except validation.ScopeError as exc:
            raise HTTPException(422, exc.message) from exc

        problem = validation.authorization_problem(
            {
                "statement": body.authorization.statement,
                "confirmed": body.authorization.confirmed,
                "confirmed_by": body.authorization.confirmed_by or principal.email,
            }
        )
        if problem:
            raise HTTPException(422, problem)
    else:
        if body.request_validation:
            raise HTTPException(
                422, "Validation needs at least one allowlisted target URL."
            )
        scope = validation.Scope(
            targets=(),
            allowed_paths=("/",),
            max_requests=1,
            timeout_seconds=validation.DEFAULT_TIMEOUT_SECONDS,
        )

    if body.source_id:
        source_rows = await db.select(
            "project_sources",
            params={
                "id": f"eq.{body.source_id}",
                "project_id": f"eq.{body.project_id}",
                "select": "id,kind,storage_path",
                "limit": "1",
            },
        )
        if not source_rows:
            raise HTTPException(404, "Source snapshot was not found for this project.")
        if not source_rows[0].get("storage_path"):
            raise HTTPException(
                422, "That source snapshot has no stored archive, so there is no code to review."
            )

    needs_approval = bool(targets) and body.request_validation
    # Validation is done: this is the point the job is accepted, so one scan is
    # taken. A store failure gives it straight back.
    consumed = await quota.consume(
        principal.id,
        route="security_assessment",
        request_id=body.request_id,
        workspace_id=workspace_id,
    )
    try:
        assessment = await repo.create(
            {
                "workspace_id": workspace_id,
                "project_id": body.project_id,
                "source_id": body.source_id,
                "title": body.title,
                "status": "awaiting_approval" if needs_approval else "queued",
                "ai_enabled": body.ai_enabled,
                "scope": {
                    **scope.public(),
                    "request_validation": bool(targets) and body.request_validation,
                },
                "authorization": {
                    "statement": body.authorization.statement,
                    "confirmed": body.authorization.confirmed,
                    "confirmed_by": body.authorization.confirmed_by or principal.email,
                    "confirmed_at": None,
                    "approved": False,
                    "approved_by": None,
                },
                "requested_by": principal.id,
            }
        )
    except SupabaseError as exc:
        await quota.refund(principal.id, consumed["key"])
        raise _store_error(exc) from exc
    except Exception:
        await quota.refund(principal.id, consumed["key"])
        raise

    return {
        "assessment": assessment,
        "validation": (
            "Validation requests wait for explicit human approval before anything is sent."
            if needs_approval
            else "No validation requests will be sent for this assessment."
        ),
    }


@router.get("/v1/workspaces/{workspace_id}/security-assessments")
async def list_assessments(
    workspace_id: str,
    limit: int = Query(20, ge=1, le=100),
    principal: Principal = Depends(get_current_user),
    repo: AssessmentRepository = Depends(get_assessment_repo),
) -> dict[str, Any]:
    role = await workspace_role(principal.token, workspace_id)
    require_member(role)
    try:
        rows = await repo.list_workspace(workspace_id, limit)
    except SupabaseError as exc:
        raise _store_error(exc) from exc
    return {"assessments": rows, "limit": limit}


@router.get("/v1/security-assessments/{assessment_id}")
async def get_assessment(
    assessment_id: str,
    principal: Principal = Depends(get_current_user),
    repo: AssessmentRepository = Depends(get_assessment_repo),
) -> dict[str, Any]:
    try:
        assessment = await repo.get(assessment_id)
    except SupabaseError as exc:
        raise _store_error(exc) from exc
    if not assessment:
        raise HTTPException(404, "Assessment was not found.")

    role = await workspace_role(principal.token, str(assessment["workspace_id"]))
    require_member(role)

    try:
        items = await repo.items(assessment_id)
        audits = await repo.validations(assessment_id)
    except SupabaseError as exc:
        raise _store_error(exc) from exc

    return {
        "assessment": assessment,
        "items": items,
        "validations": audits,
        "classification_note": (
            "scanner_confirmed and independently_verified items carry evidence. "
            "ai_hypothesis and needs_human_verification items are questions, not vulnerabilities."
        ),
    }


@router.post("/v1/security-assessments/{assessment_id}/cancel")
async def cancel_assessment(
    assessment_id: str,
    principal: Principal = Depends(get_current_user),
    repo: AssessmentRepository = Depends(get_assessment_repo),
) -> dict[str, Any]:
    try:
        assessment = await repo.get(assessment_id)
    except SupabaseError as exc:
        raise _store_error(exc) from exc
    if not assessment:
        raise HTTPException(404, "Assessment was not found.")

    role = await workspace_role(principal.token, str(assessment["workspace_id"]))
    require_role(role, WRITE_ROLES)

    if assessment.get("status") in {"completed", "failed", "cancelled"}:
        return {"assessment": assessment, "cancelled": False, "detail": "The assessment already finished."}

    cancelled = await repo.cancel_if_open(assessment_id)
    fresh = await repo.get(assessment_id)
    return {
        "assessment": fresh,
        "cancelled": cancelled is not None,
        "detail": (
            "Cancelled."
            if cancelled is not None
            else "The assessment is running; it stops at the next checkpoint."
        ),
    }


@router.post("/v1/security-assessments/{assessment_id}/approve-validation")
async def approve_validation(
    assessment_id: str,
    principal: Principal = Depends(get_current_user),
    repo: AssessmentRepository = Depends(get_assessment_repo),
) -> dict[str, Any]:
    """Human approval for the validation step. Only a write role may approve."""
    try:
        assessment = await repo.get(assessment_id)
    except SupabaseError as exc:
        raise _store_error(exc) from exc
    if not assessment:
        raise HTTPException(404, "Assessment was not found.")

    role = await workspace_role(principal.token, str(assessment["workspace_id"]))
    require_role(role, WRITE_ROLES)

    scope = dict(assessment.get("scope") or {})
    if not scope.get("targets"):
        raise HTTPException(422, "This assessment has no allowlisted target to validate.")
    if not scope.get("request_validation"):
        raise HTTPException(422, "This assessment did not request validation requests.")
    if str(assessment.get("status")) not in APPROVABLE_STATUSES:
        raise HTTPException(
            409, "Validation can only be approved before the assessment starts running."
        )

    try:
        fresh = await repo.approve_validation(assessment_id, approved_by=principal.email)
    except SupabaseError as exc:
        raise _store_error(exc) from exc
    return {"assessment": fresh, "approved": True}


@router.patch("/v1/security-assessments/{assessment_id}/items/{item_id}")
async def update_item(
    assessment_id: str,
    item_id: str,
    body: ItemUpdate,
    principal: Principal = Depends(get_current_user),
    repo: AssessmentRepository = Depends(get_assessment_repo),
) -> dict[str, Any]:
    """Human triage. A hypothesis can be accepted, dismissed or marked verified."""
    try:
        assessment = await repo.get(assessment_id)
        items = await repo.items(assessment_id)
    except SupabaseError as exc:
        raise _store_error(exc) from exc
    if not assessment:
        raise HTTPException(404, "Assessment was not found.")

    role = await workspace_role(principal.token, str(assessment["workspace_id"]))
    require_role(role, WRITE_ROLES)

    item = next((row for row in items if str(row.get("id")) == item_id), None)
    if item is None:
        raise HTTPException(404, "Assessment item was not found.")

    if body.status == "verified" and item.get("classification") == "ai_hypothesis":
        raise HTTPException(
            409,
            "An AI hypothesis cannot be marked verified directly. Attach evidence by running the "
            "relevant scanner or validation, then triage the evidence item.",
        )

    try:
        updated = await repo.set_item_status(item_id, body.status)
    except SupabaseError as exc:
        raise _store_error(exc) from exc
    return {"item": updated or item}
