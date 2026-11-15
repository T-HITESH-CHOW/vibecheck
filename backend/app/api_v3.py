"""V3 API surface: AI security reasoning and AutoFix.

Every route resolves workspace membership from the caller's own JWT inside the
service; none of them accept a workspace id from the client as authorization.
Mutating routes require a write role, and `approve` additionally requires an
explicit `confirm: true` from a reviewed screen.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from app.autofix.reasoning import answer_project_question
from app.autofix.service import AutofixService
from app.db import SupabaseRest, require_member, require_role, workspace_role
from app.security import Principal, get_current_user

router = APIRouter()

WRITE_ROLES = ("owner", "admin", "analyst", "developer")


def get_autofix_service() -> AutofixService:
    return AutofixService()


class ProposalCreate(BaseModel):
    allow_model: bool = True
    base_branch: str | None = Field(default=None, max_length=200)


class ApproveRequest(BaseModel):
    confirm: bool = False


class RejectRequest(BaseModel):
    reason: str = Field(default="", max_length=1000)


class RegenerateRequest(BaseModel):
    allow_model: bool = True


class ManualPatchRequest(BaseModel):
    diff: str = Field(min_length=1, max_length=200_000)
    note: str = Field(default="", max_length=2000)


class ReasoningRequest(BaseModel):
    allow_model: bool = True


class ProjectQuestion(BaseModel):
    question: str = Field(min_length=3, max_length=500)
    allow_model: bool = True


@router.post("/v1/findings/{finding_id}/reasoning")
async def reason_about_finding(
    finding_id: str,
    body: ReasoningRequest,
    principal: Principal = Depends(get_current_user),
    service: AutofixService = Depends(get_autofix_service),
) -> dict[str, Any]:
    return await service.reason_finding(principal, finding_id, allow_model=body.allow_model)


@router.get("/v1/findings/{finding_id}/reasoning")
async def latest_reasoning(
    finding_id: str,
    principal: Principal = Depends(get_current_user),
    service: AutofixService = Depends(get_autofix_service),
) -> dict[str, Any]:
    return await service.latest_reasoning(principal, finding_id)


@router.post("/v1/workspaces/{workspace_id}/projects/{project_id}/reasoning/ask")
async def ask_project(
    workspace_id: str,
    project_id: str,
    body: ProjectQuestion,
    principal: Principal = Depends(get_current_user),
) -> dict[str, Any]:
    role = await workspace_role(principal.token, workspace_id)
    require_member(role)

    db = SupabaseRest(principal.token)
    project_rows = await db.select(
        "projects",
        params={
            "id": f"eq.{project_id}",
            "workspace_id": f"eq.{workspace_id}",
            "select": "id,name,description",
            "limit": "1",
        },
    )
    if not project_rows:
        from fastapi import HTTPException

        raise HTTPException(404, "Project was not found in this workspace.")

    findings = await db.select(
        "findings",
        params={
            "project_id": f"eq.{project_id}",
            "select": "id,title,severity,status,file_path,rule_id,scanner,confidence",
            "order": "created_at.desc",
            "limit": "200",
        },
    )
    evidence = await db.select(
        "finding_evidence",
        params={"workspace_id": f"eq.{workspace_id}", "select": "finding_id", "limit": "1000"},
    )
    counts: dict[str, int] = {}
    for row in evidence:
        key = str(row.get("finding_id"))
        counts[key] = counts.get(key, 0) + 1
    for row in findings:
        row["evidence_count"] = counts.get(str(row.get("id")), 0)

    proposals = await db.select(
        "autofix_proposals",
        params={"project_id": f"eq.{project_id}", "select": "id,status,finding_id", "limit": "50"},
    )
    scans = await db.select(
        "scans",
        params={
            "project_id": f"eq.{project_id}",
            "select": "id,status,findings_total,created_at",
            "order": "created_at.desc",
            "limit": "10",
        },
    )
    verification = await db.select(
        "contract_verification_runs",
        params={
            "project_id": f"eq.{project_id}",
            "select": "id,status,summary,created_at",
            "order": "created_at.desc",
            "limit": "5",
        },
    )

    by_severity: dict[str, int] = {}
    for row in findings:
        by_severity[str(row.get("severity"))] = by_severity.get(str(row.get("severity")), 0) + 1

    facts = {
        "project_name": project_rows[0].get("name"),
        "findings": findings,
        "by_severity": by_severity,
        "proposals": proposals,
        "scans": scans,
        "latest_scan": scans[0] if scans else None,
        "verification_runs": verification,
    }
    result = await answer_project_question(
        body.question, facts, allow_model=body.allow_model
    )

    from app.autofix.service import AutofixService as _Service

    stored = await _Service()._persist_reasoning(  # noqa: SLF001 - shared audit trail
        principal,
        workspace_id=workspace_id,
        project_id=project_id,
        finding_id=None,
        kind="project",
        result=result,
        question=body.question,
    )
    return {**result, "session": stored}


@router.get("/v1/workspaces/{workspace_id}/autofix")
async def list_autofix(
    workspace_id: str,
    status_filter: str | None = Query(default=None, alias="status"),
    project_id: str | None = Query(default=None),
    severity: str | None = Query(default=None, pattern=r"^(critical|high|medium|low|info)$"),
    repository: str | None = Query(default=None, max_length=200),
    since: str | None = Query(default=None, max_length=40),
    limit: int = Query(default=100, ge=1, le=200),
    principal: Principal = Depends(get_current_user),
    service: AutofixService = Depends(get_autofix_service),
) -> dict[str, Any]:
    return await service.list_proposals(
        principal,
        workspace_id,
        status=status_filter,
        project_id=project_id,
        severity=severity,
        repository=repository,
        since=since,
        limit=limit,
    )


@router.post("/v1/findings/{finding_id}/autofix", status_code=201)
async def create_autofix(
    finding_id: str,
    body: ProposalCreate,
    principal: Principal = Depends(get_current_user),
    service: AutofixService = Depends(get_autofix_service),
) -> dict[str, Any]:
    return await service.create_proposal(
        principal,
        finding_id,
        allow_model=body.allow_model,
        base_branch=body.base_branch,
    )


@router.get("/v1/autofix/proposals/{proposal_id}")
async def get_autofix(
    proposal_id: str,
    principal: Principal = Depends(get_current_user),
    service: AutofixService = Depends(get_autofix_service),
) -> dict[str, Any]:
    return await service.get(principal, proposal_id)


@router.post("/v1/autofix/proposals/{proposal_id}/regenerate")
async def regenerate_autofix(
    proposal_id: str,
    body: RegenerateRequest,
    principal: Principal = Depends(get_current_user),
    service: AutofixService = Depends(get_autofix_service),
) -> dict[str, Any]:
    return await service.regenerate(principal, proposal_id, allow_model=body.allow_model)


@router.post("/v1/autofix/proposals/{proposal_id}/reject")
async def reject_autofix(
    proposal_id: str,
    body: RejectRequest,
    principal: Principal = Depends(get_current_user),
    service: AutofixService = Depends(get_autofix_service),
) -> dict[str, Any]:
    return await service.reject(principal, proposal_id, body.reason)


@router.patch("/v1/autofix/proposals/{proposal_id}/patch")
async def edit_autofix_patch(
    proposal_id: str,
    body: ManualPatchRequest,
    principal: Principal = Depends(get_current_user),
    service: AutofixService = Depends(get_autofix_service),
) -> dict[str, Any]:
    return await service.set_manual_patch(principal, proposal_id, body.diff, note=body.note)


@router.post("/v1/autofix/proposals/{proposal_id}/approve")
async def approve_autofix(
    proposal_id: str,
    body: ApproveRequest,
    principal: Principal = Depends(get_current_user),
    service: AutofixService = Depends(get_autofix_service),
) -> dict[str, Any]:
    return await service.approve(principal, proposal_id, confirm=body.confirm)


@router.post("/v1/autofix/proposals/{proposal_id}/verify")
async def verify_autofix(
    proposal_id: str,
    principal: Principal = Depends(get_current_user),
    service: AutofixService = Depends(get_autofix_service),
) -> dict[str, Any]:
    return await service.verify(principal, proposal_id)


@router.post("/v1/autofix/proposals/{proposal_id}/reconcile")
async def reconcile_autofix(
    proposal_id: str,
    principal: Principal = Depends(get_current_user),
    service: AutofixService = Depends(get_autofix_service),
) -> dict[str, Any]:
    return await service.reconcile(principal, proposal_id)
