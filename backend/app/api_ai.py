"""Workspace AI endpoints.

Everything here is workspace-scoped and authenticated with the caller's Supabase
token. The router never reaches the gateway directly: `WorkspaceAi` owns every
decision, and the gateway credential stays inside the backend process.

There is no endpoint that returns a credential, an endpoint URL, or a model id the
caller supplied. Models are named by the server, from the reviewed allowlist.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.ai.registry import TASKS
from app.ai.workspace_ai import WorkspaceAi
from app.security import Principal, get_current_user

router = APIRouter()

#: Tasks a workspace may request. Deliberately narrower than the internal TASKS
#: list: these are the six V1 user-facing operations.
ALLOWED_TASKS = (
    "finding_explanation",
    "finding_correlation",
    "code_review",
    "report_generation",
    "executive_summary",
    "remediation",
)


def get_workspace_ai() -> WorkspaceAi:
    """Overridden in tests. The real service owns the gateway client."""
    return WorkspaceAi()


class ActivateBody(BaseModel):
    # Explicit, not implied by pressing the button.
    accepted: bool = False
    consent_version: str | None = Field(default=None, max_length=32)
    terms_version: str | None = Field(default=None, max_length=32)


class AnalyseBody(BaseModel):
    task: str = Field(min_length=3, max_length=64)
    # The caller supplies evidence, never instructions. The system prompt is
    # chosen by the server for the task.
    payload: str = Field(min_length=1, max_length=20000)
    max_tokens: int | None = Field(default=None, ge=16, le=2000)


class DisableBody(BaseModel):
    reason: str | None = Field(default=None, max_length=200)


@router.get("/v1/workspaces/{workspace_id}/ai")
async def workspace_ai_status(
    workspace_id: str,
    principal: Principal = Depends(get_current_user),
    service: WorkspaceAi = Depends(get_workspace_ai),
) -> dict[str, Any]:
    """Consent state, effective status, approved models and limits."""
    return await service.status(principal, workspace_id)


@router.get("/v1/workspaces/{workspace_id}/ai/eligible")
async def workspace_ai_eligible(
    workspace_id: str,
    principal: Principal = Depends(get_current_user),
    service: WorkspaceAi = Depends(get_workspace_ai),
) -> dict[str, Any]:
    """Which models are approved for this deployment, and why the rest are not."""
    return await service.eligible(principal, workspace_id)


@router.post("/v1/workspaces/{workspace_id}/ai/activate")
async def workspace_ai_activate(
    workspace_id: str,
    body: ActivateBody,
    principal: Principal = Depends(get_current_user),
    service: WorkspaceAi = Depends(get_workspace_ai),
) -> dict[str, Any]:
    """Owner-only. Requires an accepted consent version. Idempotent."""
    return await service.activate(
        principal,
        workspace_id,
        accepted=body.accepted,
        consent_version=body.consent_version,
        terms_version=body.terms_version,
    )


@router.post("/v1/workspaces/{workspace_id}/ai/disable")
async def workspace_ai_disable(
    workspace_id: str,
    body: DisableBody | None = None,
    principal: Principal = Depends(get_current_user),
    service: WorkspaceAi = Depends(get_workspace_ai),
) -> dict[str, Any]:
    """Owner-only. Blocks new requests immediately."""
    return await service.disable(
        principal, workspace_id, reason=(body.reason if body else None)
    )


@router.get("/v1/workspaces/{workspace_id}/ai/usage")
async def workspace_ai_usage(
    workspace_id: str,
    principal: Principal = Depends(get_current_user),
    service: WorkspaceAi = Depends(get_workspace_ai),
) -> dict[str, Any]:
    return await service.usage(principal, workspace_id)


@router.get("/v1/workspaces/{workspace_id}/ai/health")
async def workspace_ai_health(
    workspace_id: str,
    principal: Principal = Depends(get_current_user),
    service: WorkspaceAi = Depends(get_workspace_ai),
) -> dict[str, Any]:
    """Reports readiness only when a gateway AND an approved model both exist."""
    await service.status(principal, workspace_id)  # membership check
    return await service.health(workspace_id)


@router.post("/v1/workspaces/{workspace_id}/ai/analyse")
async def workspace_ai_analyse(
    workspace_id: str,
    body: AnalyseBody,
    principal: Principal = Depends(get_current_user),
    service: WorkspaceAi = Depends(get_workspace_ai),
) -> dict[str, Any]:
    if body.task not in ALLOWED_TASKS:
        raise HTTPException(
            400,
            "That AI task is not available. Choose one of: "
            + ", ".join(ALLOWED_TASKS)
            + ".",
        )
    return await service.analyse(
        principal,
        workspace_id,
        task=body.task,
        system=_system_prompt(body.task),
        payload=body.payload,
        max_tokens=body.max_tokens,
    )


def _system_prompt(task: str) -> str:
    """Server-owned prompts. A caller never supplies instructions."""
    prompts = {
        "finding_explanation": (
            "Explain one security finding using only the supplied record. Reply with "
            "JSON: {\"what_it_means\",\"preconditions\",\"fix_direction\"}. Never claim "
            "exploitation, never invent evidence, and never state that a check ran."
        ),
        "finding_correlation": (
            "Group the supplied findings by shared root cause. Reply with JSON "
            "{\"groups\":[{\"title\",\"finding_ids\",\"why\"}]}. Use only supplied ids."
        ),
        "code_review": (
            "Review the supplied snippet for access-control and injection mistakes. "
            "Reply with JSON {\"observations\":[{\"title\",\"why\",\"verify\"}]}. You may "
            "be wrong: every observation must name how a human can check it."
        ),
        "report_generation": (
            "Draft a report section from the supplied rows. Reply with JSON "
            "{\"heading\",\"body\",\"limitations\"}. Never add a finding that is absent."
        ),
        "executive_summary": (
            "Summarise the supplied counts and severities for a non-technical reader. "
            "Reply with JSON {\"summary\",\"not_checked\"}. Do not imply completeness."
        ),
        "remediation": (
            "Propose a fix direction for the supplied finding. Reply with JSON "
            "{\"direction\",\"risks\",\"how_to_verify\"}. Do not output a patch that can "
            "be applied without review."
        ),
    }
    return prompts[task]
