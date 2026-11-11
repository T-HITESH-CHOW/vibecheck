"""V2 API surface: OmniRoute, contracts, verification, receipts, GitHub.

Every authenticated route resolves workspace membership in the service; none of
them trust a workspace id from the client. The webhook route is unauthenticated
by design and verifies the HMAC signature instead.
"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from starlette.responses import Response

from app.security import Principal, get_current_user
from app.v2_service import V2Service

router = APIRouter()


def get_v2_service() -> V2Service:
    return V2Service()


class RequirementInput(BaseModel):
    key: str = Field(max_length=60)
    category: str = Field(max_length=40)
    title: str = Field(max_length=160)
    statement: str = Field(max_length=2000)
    severity: Literal["critical", "high", "medium", "low"] = "high"
    component_globs: list[str] = Field(default_factory=list)
    scenario: str | None = Field(default=None, max_length=80)


class ContractCreate(BaseModel):
    project_id: str | None = None
    name: str = Field(min_length=3, max_length=120)
    description: str = Field(default="", max_length=2000)
    requirements: list[RequirementInput] = Field(default_factory=list)


class ContractUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    requirements: list[RequirementInput] | None = None


class VersionCreate(BaseModel):
    requirements: list[RequirementInput] | None = None


class PlanCreate(BaseModel):
    project_id: str = Field(min_length=1, max_length=64)
    objective: str = Field(default="", max_length=300)
    contract_version_id: str | None = None
    changed_files: list[str] = Field(default_factory=list)
    allow_model: bool = False


class TenantIsolationRequest(BaseModel):
    contract_version_id: str | None = None


@router.get("/v1/omniroute/tools")
async def omniroute_tools(service: V2Service = Depends(get_v2_service)) -> dict[str, Any]:
    return service.tools()


@router.get("/v1/omniroute/frameworks")
async def omniroute_frameworks(service: V2Service = Depends(get_v2_service)) -> dict[str, Any]:
    return service.frameworks()


@router.post("/v1/workspaces/{workspace_id}/contracts", status_code=status.HTTP_201_CREATED)
async def create_contract(
    workspace_id: str,
    body: ContractCreate,
    principal: Principal = Depends(get_current_user),
    service: V2Service = Depends(get_v2_service),
) -> dict[str, Any]:
    return await service.create_contract(
        principal,
        workspace_id,
        project_id=body.project_id,
        name=body.name,
        description=body.description,
        requirements=[item.model_dump() for item in body.requirements],
    )


@router.get("/v1/workspaces/{workspace_id}/contracts")
async def list_contracts(
    workspace_id: str,
    principal: Principal = Depends(get_current_user),
    service: V2Service = Depends(get_v2_service),
) -> dict[str, Any]:
    return await service.list_contracts(principal, workspace_id)


@router.get("/v1/contracts/{contract_id}")
async def get_contract(
    contract_id: str,
    principal: Principal = Depends(get_current_user),
    service: V2Service = Depends(get_v2_service),
) -> dict[str, Any]:
    return await service.get_contract(principal, contract_id)


@router.patch("/v1/contracts/{contract_id}")
async def update_contract(
    contract_id: str,
    body: ContractUpdate,
    principal: Principal = Depends(get_current_user),
    service: V2Service = Depends(get_v2_service),
) -> dict[str, Any]:
    return await service.update_draft(
        principal,
        contract_id,
        name=body.name,
        description=body.description,
        requirements=[item.model_dump() for item in body.requirements] if body.requirements is not None else None,
    )


@router.post("/v1/contracts/{contract_id}/versions", status_code=status.HTTP_201_CREATED)
async def create_version(
    contract_id: str,
    body: VersionCreate,
    principal: Principal = Depends(get_current_user),
    service: V2Service = Depends(get_v2_service),
) -> dict[str, Any]:
    return await service.create_version(
        principal,
        contract_id,
        requirements=[item.model_dump() for item in body.requirements] if body.requirements is not None else None,
    )


@router.post("/v1/contracts/{contract_id}/versions/{version_id}/approve")
async def approve_version(
    contract_id: str,
    version_id: str,
    principal: Principal = Depends(get_current_user),
    service: V2Service = Depends(get_v2_service),
) -> dict[str, Any]:
    return await service.approve_version(principal, contract_id, version_id)


@router.post("/v1/workspaces/{workspace_id}/plans", status_code=status.HTTP_201_CREATED)
async def create_plan(
    workspace_id: str,
    body: PlanCreate,
    principal: Principal = Depends(get_current_user),
    service: V2Service = Depends(get_v2_service),
) -> dict[str, Any]:
    return await service.create_plan(
        principal,
        workspace_id,
        project_id=body.project_id,
        objective=body.objective,
        contract_version_id=body.contract_version_id,
        changed_files=body.changed_files,
        allow_model=body.allow_model,
    )


@router.get("/v1/plans/{plan_id}")
async def get_plan(
    plan_id: str,
    principal: Principal = Depends(get_current_user),
    service: V2Service = Depends(get_v2_service),
) -> dict[str, Any]:
    return await service.get_plan(principal, plan_id)


@router.post("/v1/plans/{plan_id}/execute")
async def execute_plan(
    plan_id: str,
    principal: Principal = Depends(get_current_user),
    service: V2Service = Depends(get_v2_service),
) -> dict[str, Any]:
    return await service.execute_plan(principal, plan_id)


@router.post(
    "/v1/workspaces/{workspace_id}/projects/{project_id}/verification/tenant-isolation",
    status_code=status.HTTP_201_CREATED,
)
async def run_tenant_isolation(
    workspace_id: str,
    project_id: str,
    body: TenantIsolationRequest,
    principal: Principal = Depends(get_current_user),
    service: V2Service = Depends(get_v2_service),
) -> dict[str, Any]:
    return await service.run_tenant_isolation(
        principal,
        workspace_id,
        project_id,
        contract_version_id=body.contract_version_id,
    )


@router.get("/v1/workspaces/{workspace_id}/verification")
async def list_verification(
    workspace_id: str,
    project_id: str | None = Query(default=None),
    principal: Principal = Depends(get_current_user),
    service: V2Service = Depends(get_v2_service),
) -> dict[str, Any]:
    return await service.list_verification(principal, workspace_id, project_id=project_id)


@router.get("/v1/verification/runs/{run_id}")
async def get_verification(
    run_id: str,
    principal: Principal = Depends(get_current_user),
    service: V2Service = Depends(get_v2_service),
) -> dict[str, Any]:
    return await service.get_verification(principal, run_id)


@router.get("/v1/verification/runs/{run_id}/receipt")
async def download_receipt(
    run_id: str,
    output: Literal["json", "html", "pdf"] = Query("json"),
    principal: Principal = Depends(get_current_user),
    service: V2Service = Depends(get_v2_service),
) -> Response:
    content, media_type, filename = await service.receipt_download(principal, run_id, output=output)
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'inline; filename="{filename}"'},
    )


@router.get("/v1/workspaces/{workspace_id}/evidence")
async def list_evidence(
    workspace_id: str,
    principal: Principal = Depends(get_current_user),
    service: V2Service = Depends(get_v2_service),
) -> dict[str, Any]:
    return await service.evidence(principal, workspace_id)


@router.get("/v1/projects/{project_id}/frameworks")
async def project_frameworks(
    project_id: str,
    principal: Principal = Depends(get_current_user),
    service: V2Service = Depends(get_v2_service),
) -> dict[str, Any]:
    return await service.frameworks_for_project(principal, project_id)


@router.get("/v1/workspaces/{workspace_id}/github/events")
async def github_events(
    workspace_id: str,
    project_id: str | None = Query(default=None),
    principal: Principal = Depends(get_current_user),
    service: V2Service = Depends(get_v2_service),
) -> dict[str, Any]:
    return await service.list_github_events(principal, workspace_id, project_id=project_id)


@router.post("/v1/integrations/github/webhook", status_code=status.HTTP_202_ACCEPTED)
async def github_webhook(
    request: Request,
    service: V2Service = Depends(get_v2_service),
) -> dict[str, Any]:
    body = await request.body()
    return await service.github_webhook(
        event=request.headers.get("x-github-event", ""),
        delivery=request.headers.get("x-github-delivery"),
        body=body,
        signature=request.headers.get("x-hub-signature-256"),
    )
