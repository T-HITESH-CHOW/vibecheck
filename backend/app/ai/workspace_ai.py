"""Workspace-scoped AI: consent, activation, status and usage.

The rules this module enforces, in order:

* only the workspace **owner** may enable or disable AI;
* consent is recorded separately and is required before activation;
* activation is a job, and repeated requests reuse the open job;
* a workspace cannot be `active` unless at least one approved keyless model
  exists *and* the gateway answered a synthetic request;
* usage limits are checked before every request, and disabling AI blocks new
  requests immediately.

Nothing here touches the scan quota. A workspace that has used all its AI calls
can still run security scans, and a workspace with no scans left can still use AI.

The repository, the gateway client and the clock are injected so the whole
lifecycle is testable without a database, a gateway or a network.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable, Protocol

from fastapi import HTTPException, status as http_status

from app.ai import eligibility
from app.config import settings
from app.db import SupabaseError, SupabaseRest, workspace_role
from app.repository import utcnow
from app.scanners.redact import redact_text
from app.security import Principal

#: Bump when the consent wording changes. A workspace that accepted an older
#: version must accept the new one before AI can be re-enabled.
CONSENT_VERSION = "2026-11-26"
TERMS_VERSION = "v1"

STATUS_DISABLED = "disabled"
STATUS_ACTIVATING = "activating"
STATUS_ACTIVE = "active"
STATUS_NEEDS_ATTENTION = "needs_attention"
STATUS_NO_ELIGIBLE = "no_eligible_model"
STATUS_UNAVAILABLE = "unavailable"

OWNER = "owner"

SETTINGS_TABLE = "workspace_ai_settings"
CONSENT_TABLE = "workspace_ai_consent"
JOBS_TABLE = "workspace_ai_activation_jobs"
USAGE_TABLE = "workspace_ai_usage"


# --------------------------------------------------------------------------- #
# Repository
# --------------------------------------------------------------------------- #


class AiRepo(Protocol):
    async def get_settings(self, workspace_id: str) -> dict[str, Any] | None: ...

    async def ensure_settings(self, workspace_id: str) -> dict[str, Any]: ...

    async def update_settings(
        self, workspace_id: str, values: dict[str, Any]
    ) -> dict[str, Any]: ...

    async def record_consent(
        self,
        workspace_id: str,
        user_id: str,
        consent_version: str,
        terms_version: str,
    ) -> dict[str, Any]: ...

    async def latest_consent(self, workspace_id: str) -> dict[str, Any] | None: ...

    async def open_job(self, workspace_id: str) -> dict[str, Any] | None: ...

    async def create_job(
        self, workspace_id: str, user_id: str
    ) -> dict[str, Any]: ...

    async def update_job(
        self, job_id: str, values: dict[str, Any]
    ) -> dict[str, Any] | None: ...

    async def job(self, job_id: str) -> dict[str, Any] | None: ...

    async def usage_since(self, workspace_id: str, since: str) -> int: ...

    async def record_usage(
        self, workspace_id: str, values: dict[str, Any]
    ) -> None: ...

    async def usage_summary(self, workspace_id: str) -> dict[str, Any]: ...


class WorkspaceAiRepository:
    """Service-role persistence.

    Every method is reached only after `WorkspaceAi` has verified the caller's
    membership and role with the caller's own token, mirroring `AiJobRepository`.
    """

    def __init__(self, db: SupabaseRest | None = None) -> None:
        self._db = db or SupabaseRest(service=True)

    async def get_settings(self, workspace_id: str) -> dict[str, Any] | None:
        rows = await self._db.select(
            SETTINGS_TABLE,
            params={
                "workspace_id": f"eq.{workspace_id}",
                "select": "*",
                "limit": "1",
            },
        )
        return rows[0] if rows else None

    async def ensure_settings(self, workspace_id: str) -> dict[str, Any]:
        existing = await self.get_settings(workspace_id)
        if existing:
            return existing
        created = await self._db.insert(
            SETTINGS_TABLE,
            {
                "workspace_id": workspace_id,
                "status": STATUS_DISABLED,
                "daily_request_limit": settings.ai_workspace_daily_limit,
                "max_request_chars": settings.ai_max_context_chars,
            },
        )
        row = created[0] if isinstance(created, list) else created
        return row or {"workspace_id": workspace_id, "status": STATUS_DISABLED}

    async def update_settings(
        self, workspace_id: str, values: dict[str, Any]
    ) -> dict[str, Any]:
        rows = await self._db.update(
            SETTINGS_TABLE,
            values={**values, "updated_at": utcnow()},
            params={"workspace_id": f"eq.{workspace_id}"},
        )
        row = rows[0] if isinstance(rows, list) and rows else rows
        return row or {"workspace_id": workspace_id, **values}

    async def record_consent(
        self,
        workspace_id: str,
        user_id: str,
        consent_version: str,
        terms_version: str,
    ) -> dict[str, Any]:
        rows = await self._db.insert(
            CONSENT_TABLE,
            {
                "workspace_id": workspace_id,
                "accepted_by": user_id,
                "consent_version": consent_version,
                "terms_version": terms_version,
            },
        )
        return rows[0] if isinstance(rows, list) else rows

    async def latest_consent(self, workspace_id: str) -> dict[str, Any] | None:
        rows = await self._db.select(
            CONSENT_TABLE,
            params={
                "workspace_id": f"eq.{workspace_id}",
                "select": "id,workspace_id,accepted_by,consent_version,terms_version,accepted_at",
                "order": "accepted_at.desc",
                "limit": "1",
            },
        )
        return rows[0] if rows else None

    async def open_job(self, workspace_id: str) -> dict[str, Any] | None:
        rows = await self._db.select(
            JOBS_TABLE,
            params={
                "workspace_id": f"eq.{workspace_id}",
                "status": "in.(queued,running)",
                "select": "*",
                "order": "created_at.desc",
                "limit": "1",
            },
        )
        return rows[0] if rows else None

    async def create_job(self, workspace_id: str, user_id: str) -> dict[str, Any]:
        rows = await self._db.insert(
            JOBS_TABLE,
            {
                "workspace_id": workspace_id,
                "requested_by": user_id,
                "status": "queued",
                "stage": "queued",
            },
        )
        return rows[0] if isinstance(rows, list) else rows

    async def update_job(
        self, job_id: str, values: dict[str, Any]
    ) -> dict[str, Any] | None:
        rows = await self._db.update(
            JOBS_TABLE, values=values, params={"id": f"eq.{job_id}"}
        )
        return rows[0] if isinstance(rows, list) and rows else None

    async def job(self, job_id: str) -> dict[str, Any] | None:
        rows = await self._db.select(
            JOBS_TABLE, params={"id": f"eq.{job_id}", "select": "*", "limit": "1"}
        )
        return rows[0] if rows else None

    async def usage_since(self, workspace_id: str, since: str) -> int:
        rows = await self._db.select(
            USAGE_TABLE,
            params={
                "workspace_id": f"eq.{workspace_id}",
                "created_at": f"gte.{since}",
                "select": "id",
            },
            count=True,
        )
        return getattr(self._db, "total", None) or len(rows or [])

    async def record_usage(
        self, workspace_id: str, values: dict[str, Any]
    ) -> None:
        await self._db.insert(USAGE_TABLE, {"workspace_id": workspace_id, **values})

    async def queued_jobs(self, limit: int = 3) -> list[dict[str, Any]]:
        return await self._db.select(
            JOBS_TABLE,
            params={
                "status": "eq.queued",
                "select": "*",
                "order": "created_at.asc",
                "limit": str(max(1, min(limit, 20))),
            },
        )

    async def claim_job(self, job_id: str) -> dict[str, Any] | None:
        """Atomic-ish claim: the update only matches while the row is still queued."""
        rows = await self._db.update(
            JOBS_TABLE,
            values={"status": "running", "started_at": utcnow()},
            params={"id": f"eq.{job_id}", "status": "eq.queued"},
        )
        return rows[0] if isinstance(rows, list) and rows else None

    async def usage_summary(self, workspace_id: str) -> dict[str, Any]:
        day_start = _start_of_day()
        hour_start = (
            datetime.now(timezone.utc) - timedelta(hours=1)
        ).isoformat()
        return {
            "today": await self.usage_since(workspace_id, day_start),
            "last_hour": await self.usage_since(workspace_id, hour_start),
            "daily_limit": settings.ai_workspace_daily_limit,
            "hourly_limit": settings.ai_workspace_hourly_limit,
        }


# --------------------------------------------------------------------------- #
# Gateway
# --------------------------------------------------------------------------- #


class Gateway(Protocol):
    @property
    def configured(self) -> bool: ...

    async def health(self) -> dict[str, Any]: ...

    async def complete(
        self, system: str, user: str, *, max_tokens: int = 900
    ) -> Any: ...


def _start_of_day() -> str:
    """Midnight in the deployment's business timezone, expressed as UTC.

    Deliberately independent of the scan quota's Asia/Kolkata reset: AI limits
    are a separate budget, and coupling them would make one outage look like the
    other.
    """
    now = datetime.now(timezone.utc)
    return now.replace(hour=0, minute=0, second=0, microsecond=0).isoformat()


# --------------------------------------------------------------------------- #
# Service
# --------------------------------------------------------------------------- #


@dataclass
class ActivationOutcome:
    status: str
    detail: str
    steps: list[dict[str, Any]] = field(default_factory=list)

    def as_public(self) -> dict[str, Any]:
        return {"status": self.status, "detail": self.detail, "steps": self.steps}


class WorkspaceAi:
    def __init__(
        self,
        repo: AiRepo | None = None,
        gateway: Gateway | None = None,
        *,
        allowlist_loader: Callable[[], eligibility.Allowlist] | None = None,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self._repo = repo or WorkspaceAiRepository()
        self._gateway = gateway
        self._allowlist = allowlist_loader or eligibility.load_allowlist
        self._now = now or (lambda: datetime.now(timezone.utc))
        # In-process concurrency guard. Documented as per-instance, not global.
        self._in_flight = 0

    # ---------------------------------------------------------------- helpers
    def _gateway_client(self) -> Gateway:
        if self._gateway is None:
            from app.ai.omniroute import OmniRoute

            self._gateway = OmniRoute()
        return self._gateway

    async def _require_owner(self, principal: Principal, workspace_id: str) -> None:
        role = await workspace_role(principal.token, workspace_id)
        if role is None:
            raise HTTPException(404, "Workspace not found.")
        if role != OWNER:
            raise HTTPException(
                http_status.HTTP_403_FORBIDDEN,
                "Only the workspace owner can change AI settings.",
            )

    async def _require_member(self, principal: Principal, workspace_id: str) -> None:
        role = await workspace_role(principal.token, workspace_id)
        if role is None:
            raise HTTPException(404, "Workspace not found.")

    def _selection(self) -> eligibility.Selection:
        return eligibility.select_for_task(
            "finding_explanation", allowlist=self._allowlist(), now=self._now()
        )

    # ---------------------------------------------------------------- queries
    async def status(self, principal: Principal, workspace_id: str) -> dict[str, Any]:
        await self._require_member(principal, workspace_id)
        row = await self._repo.get_settings(workspace_id) or {}
        consent = await self._repo.latest_consent(workspace_id)
        selection = self._selection()
        job = await self._repo.open_job(workspace_id)

        approved = selection.entries
        consent_current = bool(
            consent and consent.get("consent_version") == CONSENT_VERSION
        )
        # A stored `active` is only reported as active while an approved model
        # still exists. Otherwise the honest answer is "needs attention".
        stored = row.get("status") or STATUS_DISABLED
        effective = stored
        if stored == STATUS_ACTIVE and not approved:
            effective = STATUS_NEEDS_ATTENTION
        elif stored in {STATUS_DISABLED, STATUS_NO_ELIGIBLE} and not approved:
            effective = STATUS_NO_ELIGIBLE

        return {
            "workspace_id": workspace_id,
            "status": effective,
            "stored_status": stored,
            "status_reason": row.get("status_reason"),
            "consent_required": True,
            "consent_version": CONSENT_VERSION,
            "terms_version": TERMS_VERSION,
            "consent": (
                {
                    "accepted": consent_current,
                    "version": consent.get("consent_version") if consent else None,
                    "accepted_at": consent.get("accepted_at") if consent else None,
                }
            ),
            "eligible_models": [entry.as_public() for entry in approved],
            "eligible_count": len(approved),
            "catalogue_size": len(self._allowlist().entries),
            "rejected_models": selection.rejected,
            "active_model": row.get("active_model_key"),
            "active_provider": row.get("active_provider"),
            "last_health_at": row.get("last_health_at"),
            "last_health_ok": row.get("last_health_ok"),
            "last_health_detail": row.get("last_health_detail"),
            "activation_pending": bool(job),
            "activation_job": (
                {
                    "id": job.get("id"),
                    "status": job.get("status"),
                    "stage": job.get("stage"),
                }
                if job
                else None
            ),
            "limits": {
                "daily_requests": settings.ai_workspace_daily_limit,
                "hourly_requests": settings.ai_workspace_hourly_limit,
                "concurrent_requests": settings.ai_workspace_concurrency,
                "max_request_chars": settings.ai_max_context_chars,
                "max_output_tokens": settings.ai_max_output_tokens,
            },
        }

    async def eligible(self, principal: Principal, workspace_id: str) -> dict[str, Any]:
        await self._require_member(principal, workspace_id)
        allowlist = self._allowlist()
        return {
            "workspace_id": workspace_id,
            "allowlist": allowlist.as_public(now=self._now()),
            "selection": self._selection().as_public(),
            "policy": {
                "requires": [
                    "no upstream API key",
                    "no OAuth or provider account",
                    "no trial or promotional credit",
                    "terms explicitly permit third-party SaaS use",
                    "availability verified within "
                    f"{eligibility.MAX_VERIFICATION_AGE_DAYS} days",
                ],
                "max_verification_age_days": eligibility.MAX_VERIFICATION_AGE_DAYS,
            },
        }

    # ------------------------------------------------------------- activation
    async def activate(
        self,
        principal: Principal,
        workspace_id: str,
        *,
        accepted: bool,
        consent_version: str | None = None,
        terms_version: str | None = None,
    ) -> dict[str, Any]:
        """Owner-only, consent-gated, idempotent activation."""
        await self._require_owner(principal, workspace_id)

        if consent_version and consent_version != CONSENT_VERSION:
            raise HTTPException(
                409,
                "These AI conditions have changed. Reload the page and review the "
                "current version before enabling AI.",
            )

        consent = await self._repo.latest_consent(workspace_id)
        consent_current = bool(
            consent and consent.get("consent_version") == CONSENT_VERSION
        )
        if not accepted and not consent_current:
            raise HTTPException(
                400, "AI conditions must be accepted before AI can be enabled."
            )

        if accepted and not consent_current:
            consent = await self._repo.record_consent(
                workspace_id,
                principal.id,
                CONSENT_VERSION,
                terms_version or TERMS_VERSION,
            )

        await self._repo.ensure_settings(workspace_id)

        # No approved model: report it now rather than queueing a job that can
        # only fail. This is the shipped state of the policy.
        selection = self._selection()
        if not selection.ok:
            await self._repo.update_settings(
                workspace_id,
                {
                    "status": STATUS_NO_ELIGIBLE,
                    "status_reason": (
                        "No approved keyless model is available. An operator must "
                        "complete a provider terms review before AI can be enabled."
                    ),
                    "consent_id": (consent or {}).get("id"),
                },
            )
            return {
                "status": STATUS_NO_ELIGIBLE,
                "detail": "No eligible keyless model. Nothing will be charged and no "
                "request will be sent.",
                "job": None,
            }

        existing = await self._repo.open_job(workspace_id)
        if existing:
            await self._repo.update_settings(
                workspace_id, {"status": STATUS_ACTIVATING}
            )
            return {
                "status": STATUS_ACTIVATING,
                "detail": "An activation job is already queued for this workspace.",
                "job": {"id": existing.get("id"), "status": existing.get("status")},
            }

        job = await self._repo.create_job(workspace_id, principal.id)
        await self._repo.update_settings(
            workspace_id,
            {
                "status": STATUS_ACTIVATING,
                "status_reason": None,
                "consent_id": (consent or {}).get("id"),
                "enabled_by": principal.id,
                "enabled_at": utcnow(),
            },
        )
        return {
            "status": STATUS_ACTIVATING,
            "detail": "Activation queued. A worker verifies the gateway and the model.",
            "job": {"id": job.get("id"), "status": job.get("status")},
        }

    async def disable(
        self, principal: Principal, workspace_id: str, *, reason: str | None = None
    ) -> dict[str, Any]:
        await self._require_owner(principal, workspace_id)
        await self._repo.update_settings(
            workspace_id,
            {
                "status": STATUS_DISABLED,
                "status_reason": reason or "Disabled by the workspace owner.",
                "disabled_by": principal.id,
                "disabled_at": utcnow(),
                "active_model_key": None,
                "active_provider": None,
            },
        )
        job = await self._repo.open_job(workspace_id)
        if job:
            await self._repo.update_job(
                job["id"],
                {
                    "status": "cancelled",
                    "finished_at": utcnow(),
                    "error_message": "Cancelled because AI was disabled.",
                },
            )
        return {
            "status": STATUS_DISABLED,
            "detail": "AI is disabled. New AI requests from this workspace are refused.",
        }

    # -------------------------------------------------------------- execution
    async def analyse(
        self,
        principal: Principal,
        workspace_id: str,
        *,
        task: str,
        system: str,
        payload: str,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        """Run one task, or refuse with a reason. Never silently degrades."""
        await self._require_member(principal, workspace_id)
        settings_row = await self._repo.get_settings(workspace_id) or {}
        if (settings_row.get("status") or STATUS_DISABLED) != STATUS_ACTIVE:
            raise HTTPException(
                409, "AI is not active for this workspace. Enable it in AI settings."
            )

        limit_chars = int(
            settings_row.get("max_request_chars") or settings.ai_max_context_chars
        )
        # Measure what the caller sent, before redaction: redaction collapses long
        # tokens, so checking afterwards would let an oversized request through.
        if len(payload) > limit_chars:
            raise HTTPException(
                413,
                f"The request is larger than this workspace's AI limit "
                f"({limit_chars} characters).",
            )

        # Redaction is defence in depth: callers should already have redacted, but
        # a mistake there must not put a live credential into a third-party
        # model's prompt.
        payload = redact_text(payload)

        selection = self._selection()
        if not selection.ok:
            await self._repo.record_usage(
                workspace_id,
                {"task": task, "status": "no_model", "request_chars": len(payload)},
            )
            raise HTTPException(
                503,
                "No approved keyless model is available. No paid model will be used "
                "as a fallback.",
            )

        usage = await self._repo.usage_summary(workspace_id)
        if usage["today"] >= usage["daily_limit"]:
            raise HTTPException(
                429,
                "This workspace has reached its daily AI limit. Limits reset at "
                "midnight UTC.",
            )
        if usage["last_hour"] >= usage["hourly_limit"]:
            raise HTTPException(
                429, "This workspace has reached its hourly AI limit. Try again later."
            )
        if self._in_flight >= settings.ai_workspace_concurrency:
            raise HTTPException(
                429, "Too many AI requests are running for this workspace."
            )

        entry = selection.entries[0]
        self._in_flight += 1
        started = time.monotonic()
        try:
            completion = await asyncio.wait_for(
                self._gateway_client().complete(
                    system,
                    payload,
                    max_tokens=min(
                        max_tokens or settings.ai_max_output_tokens,
                        settings.ai_max_output_tokens,
                    ),
                ),
                timeout=settings.ai_request_timeout_seconds,
            )
        except asyncio.TimeoutError as exc:
            await self._record_failure(workspace_id, task, entry, "timeout", len(payload), started)
            raise HTTPException(504, "The AI gateway did not answer in time.") from exc
        except Exception as exc:  # noqa: BLE001 - typed by the gateway
            kind = getattr(exc, "kind", None) or type(exc).__name__
            await self._record_failure(workspace_id, task, entry, kind, len(payload), started)
            raise HTTPException(
                502, "The AI gateway failed. No fallback model was used."
            ) from exc

        latency_ms = int((time.monotonic() - started) * 1000)
        gateway_usage = getattr(completion, "usage", {}) or {}
        reported = bool(
            gateway_usage.get("prompt_tokens") or gateway_usage.get("completion_tokens")
        )
        await self._repo.record_usage(
            workspace_id,
            {
                "task": task,
                "model_key": entry.key,
                "provider": entry.provider,
                "status": "ok",
                "latency_ms": latency_ms,
                "prompt_tokens": gateway_usage.get("prompt_tokens") if reported else None,
                "completion_tokens": (
                    gateway_usage.get("completion_tokens") if reported else None
                ),
                "usage_reported": reported,
                "request_chars": len(payload),
            },
        )
        # The model that answered is recorded, not the one we asked for: the
        # gateway may have routed differently and the record must be true.
        model = getattr(completion, "model", None) or entry.model
        return {
            "task": task,
            "text": getattr(completion, "text", ""),
            "model": model,
            "model_key": entry.key,
            "provider": entry.provider,
            "latency_ms": latency_ms,
            "usage_reported": reported,
            "usage": gateway_usage if reported else None,
            "disclaimer": (
                "AI output can be wrong. Review every conclusion against the stored "
                "evidence before acting on it."
            ),
        }

    async def _record_failure(
        self,
        workspace_id: str,
        task: str,
        entry: eligibility.AllowlistEntry,
        kind: str,
        request_chars: int,
        started: float,
    ) -> None:
        await self._repo.record_usage(
            workspace_id,
            {
                "task": task,
                "model_key": entry.key,
                "provider": entry.provider,
                "status": "failed",
                "latency_ms": int((time.monotonic() - started) * 1000),
                "error_kind": str(kind)[:80],
                "request_chars": request_chars,
            },
        )

    # ------------------------------------------------------------- activation worker
    async def process_activation_job(self, job: dict[str, Any]) -> ActivationOutcome:
        """Verify the gateway and the model, then set the workspace status.

        Steps are recorded so the UI can explain exactly which check failed.
        """
        workspace_id = job["workspace_id"]
        job_id = job["id"]
        steps: list[dict[str, Any]] = []
        await self._repo.update_job(
            job_id,
            {
                "status": "running",
                "stage": "eligibility",
                "started_at": utcnow(),
                "attempts": int(job.get("attempts") or 0) + 1,
            },
        )

        def done(outcome: ActivationOutcome) -> ActivationOutcome:
            return outcome

        # 1. Eligibility — checked first, because it costs nothing and is the
        #    most common reason activation cannot succeed.
        selection = self._selection()
        steps.append(
            {
                "check": "eligible_models",
                "ok": selection.ok,
                "detail": (
                    f"{len(selection.entries)} approved model(s)"
                    if selection.ok
                    else "no approved keyless model"
                ),
            }
        )
        if not selection.ok:
            outcome = ActivationOutcome(
                status=STATUS_NO_ELIGIBLE,
                detail="No approved keyless model exists. An operator must complete a "
                "provider terms review; nothing was sent to any provider.",
                steps=steps,
            )
            await self._finish(job_id, workspace_id, outcome)
            return outcome

        # 2. Gateway configured and reachable.
        gateway = self._gateway_client()
        if not gateway.configured:
            steps.append(
                {
                    "check": "gateway_configured",
                    "ok": False,
                    "detail": "OMNIROUTE_BASE_URL and OMNIROUTE_API_KEY are not both set.",
                }
            )
            outcome = ActivationOutcome(
                status=STATUS_UNAVAILABLE,
                detail="The AI gateway is not configured on this deployment.",
                steps=steps,
            )
            await self._finish(job_id, workspace_id, outcome)
            return outcome

        health = await gateway.health()
        reachable = bool(health.get("reachable"))
        steps.append(
            {
                "check": "gateway_health",
                "ok": reachable,
                "detail": str(health.get("detail") or "")[:300],
            }
        )
        if not reachable:
            outcome = ActivationOutcome(
                status=STATUS_UNAVAILABLE,
                detail="The AI gateway did not answer a health probe.",
                steps=steps,
            )
            await self._finish(job_id, workspace_id, outcome)
            return outcome

        # 3. Synthetic request. No workspace evidence is sent — deliberately.
        entry = selection.entries[0]
        await self._repo.update_job(job_id, {"stage": "synthetic_request"})
        try:
            completion = await asyncio.wait_for(
                gateway.complete(
                    "Reply with the single word READY.",
                    "Return READY.",
                    max_tokens=8,
                ),
                timeout=settings.ai_request_timeout_seconds,
            )
            text = getattr(completion, "text", "") or ""
            ok = bool(text.strip())
            model = getattr(completion, "model", entry.model)
        except Exception as exc:  # noqa: BLE001 - reported, never retried here
            ok = False
            model = entry.model
            text = f"{type(exc).__name__}"
        steps.append(
            {
                "check": "synthetic_request",
                "ok": ok,
                "model": model,
                "detail": (
                    f"answered via {model}" if ok else f"no answer ({text[:80]})"
                ),
            }
        )

        outcome = (
            ActivationOutcome(
                status=STATUS_ACTIVE,
                detail=f"AI is active on {entry.key}.",
                steps=steps,
            )
            if ok
            else ActivationOutcome(
                status=STATUS_NEEDS_ATTENTION,
                detail="The gateway is reachable but the model did not answer a "
                "synthetic request.",
                steps=steps,
            )
        )
        await self._finish(job_id, workspace_id, outcome, entry=entry if ok else None)
        return outcome

    async def _finish(
        self,
        job_id: str,
        workspace_id: str,
        outcome: ActivationOutcome,
        *,
        entry: eligibility.AllowlistEntry | None = None,
    ) -> None:
        await self._repo.update_job(
            job_id,
            {
                "status": "completed" if outcome.status == STATUS_ACTIVE else "failed",
                "stage": "done",
                "finished_at": utcnow(),
                "steps": outcome.steps,
                "result": outcome.as_public(),
                "error_message": (
                    None if outcome.status == STATUS_ACTIVE else outcome.detail[:500]
                ),
            },
        )
        values: dict[str, Any] = {
            "status": outcome.status,
            "status_reason": outcome.detail[:500],
            "last_health_at": utcnow(),
            "last_health_ok": outcome.status == STATUS_ACTIVE,
            "last_health_detail": outcome.detail[:500],
        }
        # Always written: a failed reactivation must not leave a stale model key
        # behind, or the status page would name a model that is not in use.
        values["active_model_key"] = entry.key if entry is not None else None
        values["active_provider"] = entry.provider if entry is not None else None
        await self._repo.update_settings(workspace_id, values)

    async def usage(self, principal: Principal, workspace_id: str) -> dict[str, Any]:
        """Measured usage only. Token counts appear only when upstream reported them."""
        await self._require_member(principal, workspace_id)
        summary = await self._repo.usage_summary(workspace_id)
        return {
            "workspace_id": workspace_id,
            "today": summary["today"],
            "last_hour": summary["last_hour"],
            "daily_limit": summary["daily_limit"],
            "hourly_limit": summary["hourly_limit"],
            "remaining_today": max(summary["daily_limit"] - summary["today"], 0),
            "measured": True,
            "note": (
                "Requests are counted per accepted call. Token counts are recorded "
                "only when the gateway reports them; they are never estimated."
            ),
        }

    async def process_queued(self, limit: int = 3) -> int:
        """Claim and process queued activation jobs. Returns how many ran.

        Called from the existing worker loop, so activation needs no new
        infrastructure. A job that raises is marked failed rather than retried
        forever.
        """
        queued = await self._repo.queued_jobs(limit)  # type: ignore[attr-defined]
        handled = 0
        for job in queued:
            claimed = await self._repo.claim_job(job["id"])  # type: ignore[attr-defined]
            if not claimed:
                continue
            try:
                await self.process_activation_job(claimed)
            except Exception as exc:  # noqa: BLE001 - one job must not kill the loop
                await self._repo.update_job(
                    job["id"],
                    {
                        "status": "failed",
                        "finished_at": utcnow(),
                        "error_message": type(exc).__name__,
                    },
                )
            handled += 1
        return handled

    async def health(self, workspace_id: str) -> dict[str, Any]:
        """Gateway health for the console. Never claims a model works untested."""
        gateway = self._gateway_client()
        probe = await gateway.health() if gateway.configured else {
            "configured": False,
            "reachable": None,
            "detail": "OMNIROUTE_BASE_URL and OMNIROUTE_API_KEY are not both set.",
        }
        selection = self._selection()
        return {
            "workspace_id": workspace_id,
            "gateway": probe,
            "eligible_count": len(selection.entries),
            "ready": bool(probe.get("reachable")) and selection.ok,
            "detail": (
                "Ready" if probe.get("reachable") and selection.ok else
                "Not ready: both a reachable gateway and an approved model are required."
            ),
        }
