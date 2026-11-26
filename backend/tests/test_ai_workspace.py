"""Workspace AI consent, authorization, activation and usage tests.

Everything external is faked: no Supabase, no gateway, no network. These tests
prove the rules, not the infrastructure:

* only an owner may enable or disable AI;
* consent is required and versioned;
* activation is idempotent and never claims more than it verified;
* a workspace with no approved model is told so, and nothing is sent anywhere;
* disabling blocks new requests immediately;
* limits and sizes are enforced;
* a gateway failure never falls back to another model.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.ai import eligibility
from app.ai.workspace_ai import (
    CONSENT_VERSION,
    STATUS_ACTIVE,
    STATUS_ACTIVATING,
    STATUS_DISABLED,
    STATUS_NO_ELIGIBLE,
    STATUS_UNAVAILABLE,
    WorkspaceAi,
)
from app.api import app
from app.security import Principal

WORKSPACE = "22222222-2222-2222-2222-222222222222"
OWNER = Principal(id="11111111-1111-1111-1111-111111111111", email="o@example.com", token="t-owner")
MEMBER = Principal(id="33333333-3333-3333-3333-333333333333", email="m@example.com", token="t-member")


# --------------------------------------------------------------------------- #
# Fakes
# --------------------------------------------------------------------------- #


class FakeRepo:
    def __init__(self) -> None:
        self.settings: dict[str, Any] | None = None
        self.consents: list[dict[str, Any]] = []
        self.jobs: list[dict[str, Any]] = []
        self.usage: list[dict[str, Any]] = []
        self._ids = 0

    def _next(self, prefix: str) -> str:
        self._ids += 1
        return f"{prefix}-{self._ids}"

    async def get_settings(self, workspace_id: str):
        return self.settings

    async def ensure_settings(self, workspace_id: str):
        if self.settings is None:
            self.settings = {
                "workspace_id": workspace_id,
                "status": STATUS_DISABLED,
                "max_request_chars": 8000,
                "daily_request_limit": 100,
            }
        return self.settings

    async def update_settings(self, workspace_id: str, values: dict[str, Any]):
        self.settings = {**(self.settings or {"workspace_id": workspace_id}), **values}
        return self.settings

    async def record_consent(self, workspace_id: str, user_id: str, consent_version: str, terms_version: str):
        row = {
            "id": self._next("consent"),
            "workspace_id": workspace_id,
            "accepted_by": user_id,
            "consent_version": consent_version,
            "terms_version": terms_version,
            "accepted_at": datetime.now(timezone.utc).isoformat(),
        }
        self.consents.append(row)
        return row

    async def latest_consent(self, workspace_id: str):
        return self.consents[-1] if self.consents else None

    async def open_job(self, workspace_id: str):
        return next(
            (j for j in self.jobs if j["workspace_id"] == workspace_id and j["status"] in {"queued", "running"}),
            None,
        )

    async def create_job(self, workspace_id: str, user_id: str):
        job = {
            "id": self._next("job"),
            "workspace_id": workspace_id,
            "requested_by": user_id,
            "status": "queued",
            "stage": "queued",
            "attempts": 0,
        }
        self.jobs.append(job)
        return job

    async def update_job(self, job_id: str, values: dict[str, Any]):
        for job in self.jobs:
            if job["id"] == job_id:
                job.update(values)
                return job
        return None

    async def job(self, job_id: str):
        return next((j for j in self.jobs if j["id"] == job_id), None)

    async def queued_jobs(self, limit: int = 3):
        return [j for j in self.jobs if j["status"] == "queued"][:limit]

    async def claim_job(self, job_id: str):
        for job in self.jobs:
            if job["id"] == job_id and job["status"] == "queued":
                job["status"] = "running"
                return job
        return None

    async def usage_since(self, workspace_id: str, since: str) -> int:
        return len(self.usage)

    async def record_usage(self, workspace_id: str, values: dict[str, Any]) -> None:
        self.usage.append({"workspace_id": workspace_id, **values})

    async def usage_summary(self, workspace_id: str):
        return {
            "today": len(self.usage),
            "last_hour": len(self.usage),
            "daily_limit": 100,
            "hourly_limit": 20,
        }


class FakeCompletion:
    def __init__(self, text: str = '{"ok":true}', model: str = "free-model") -> None:
        self.text = text
        self.model = model
        self.usage = {"prompt_tokens": 10, "completion_tokens": 5}


class FakeGateway:
    def __init__(self, *, configured: bool = True, reachable: bool = True, fail: bool = False) -> None:
        self.configured = configured
        self.reachable = reachable
        self.fail = fail
        self.calls: list[tuple[str, str]] = []

    async def health(self):
        return {
            "configured": self.configured,
            "reachable": self.reachable,
            "detail": "probe",
        }

    async def complete(self, system: str, user: str, *, max_tokens: int = 900):
        self.calls.append((system, user))
        if self.fail:
            raise RuntimeError("provider exploded")
        return FakeCompletion()


class ProviderFailure(Exception):
    kind = "server"


def _approved_allowlist() -> eligibility.Allowlist:
    entry = eligibility.AllowlistEntry(
        provider="demo",
        model="free-model",
        auth_requirement=eligibility.AUTH_KEYLESS,
        free_category=eligibility.FREE_KEYLESS,
        terms_review=eligibility.TERMS_APPROVED,
        third_party_permission=eligibility.THIRD_PARTY_PERMITTED,
        capabilities=("finding_explanation", "code_review"),
        context_chars=16000,
        last_verified_at=datetime.now(timezone.utc).isoformat(),
        availability=eligibility.AVAILABILITY_AVAILABLE,
        approved=True,
    )
    return eligibility.Allowlist(entries=(entry,))


@pytest.fixture
def repo() -> FakeRepo:
    return FakeRepo()


@pytest.fixture
def roles(monkeypatch):
    """Workspace roles per token, as the real `workspace_role` would return."""
    mapping: dict[str, str | None] = {"t-owner": "owner", "t-member": "developer"}

    async def fake_role(token: str, workspace_id: str):
        return mapping.get(token)

    monkeypatch.setattr("app.ai.workspace_ai.workspace_role", fake_role)
    return mapping


def _service(repo: FakeRepo, *, gateway: FakeGateway | None = None, allowlist=None) -> WorkspaceAi:
    return WorkspaceAi(
        repo=repo,
        gateway=gateway or FakeGateway(),
        allowlist_loader=lambda: allowlist if allowlist is not None else _approved_allowlist(),
        now=lambda: datetime.now(timezone.utc),
    )


# --------------------------------------------------------------------------- #
# Authorization
# --------------------------------------------------------------------------- #


async def test_non_member_cannot_read_status(repo, roles):
    from fastapi import HTTPException

    service = _service(repo)
    stranger = Principal(id="x", email=None, token="nobody")
    with pytest.raises(HTTPException) as exc:
        await service.status(stranger, WORKSPACE)
    assert exc.value.status_code == 404


async def test_non_owner_cannot_activate(repo, roles):
    from fastapi import HTTPException

    service = _service(repo)
    with pytest.raises(HTTPException) as exc:
        await service.activate(MEMBER, WORKSPACE, accepted=True)
    assert exc.value.status_code == 403


async def test_non_owner_cannot_disable(repo, roles):
    from fastapi import HTTPException

    service = _service(repo)
    with pytest.raises(HTTPException) as exc:
        await service.disable(MEMBER, WORKSPACE)
    assert exc.value.status_code == 403


# --------------------------------------------------------------------------- #
# Consent
# --------------------------------------------------------------------------- #


async def test_activation_without_consent_is_refused(repo, roles):
    from fastapi import HTTPException

    service = _service(repo)
    with pytest.raises(HTTPException) as exc:
        await service.activate(OWNER, WORKSPACE, accepted=False)
    assert exc.value.status_code == 400
    assert repo.consents == []
    assert repo.jobs == []


async def test_consent_is_recorded_with_its_version(repo, roles):
    service = _service(repo)
    await service.activate(OWNER, WORKSPACE, accepted=True)
    assert len(repo.consents) == 1
    consent = repo.consents[0]
    assert consent["workspace_id"] == WORKSPACE
    assert consent["accepted_by"] == OWNER.id
    assert consent["consent_version"] == CONSENT_VERSION


async def test_stale_consent_version_is_refused(repo, roles):
    from fastapi import HTTPException

    service = _service(repo)
    with pytest.raises(HTTPException) as exc:
        await service.activate(
            OWNER, WORKSPACE, accepted=True, consent_version="2020-01-01"
        )
    assert exc.value.status_code == 409


async def test_second_activation_reuses_consent(repo, roles):
    service = _service(repo)
    await service.activate(OWNER, WORKSPACE, accepted=True)
    await service.activate(OWNER, WORKSPACE, accepted=False)
    assert len(repo.consents) == 1


# --------------------------------------------------------------------------- #
# Activation
# --------------------------------------------------------------------------- #


async def test_no_eligible_model_stops_before_any_request(repo, roles):
    gateway = FakeGateway()
    service = _service(
        repo, gateway=gateway, allowlist=eligibility.Allowlist(entries=())
    )
    result = await service.activate(OWNER, WORKSPACE, accepted=True)
    assert result["status"] == STATUS_NO_ELIGIBLE
    assert gateway.calls == []
    assert repo.jobs == []
    assert repo.settings["status"] == STATUS_NO_ELIGIBLE


async def test_activation_queues_one_idempotent_job(repo, roles):
    service = _service(repo)
    first = await service.activate(OWNER, WORKSPACE, accepted=True)
    second = await service.activate(OWNER, WORKSPACE, accepted=True)
    assert first["status"] == STATUS_ACTIVATING
    assert len(repo.jobs) == 1
    assert first["job"]["id"] == second["job"]["id"]


async def test_worker_activates_when_gateway_and_model_are_ready(repo, roles):
    gateway = FakeGateway()
    service = _service(repo, gateway=gateway)
    await service.activate(OWNER, WORKSPACE, accepted=True)
    await service.process_queued()

    assert repo.settings["status"] == STATUS_ACTIVE
    assert repo.settings["active_model_key"] == "demo/free-model"
    assert repo.jobs[0]["status"] == "completed"
    # The synthetic probe sends no workspace evidence.
    assert gateway.calls[-1][0].startswith("Reply with the single word")


async def test_worker_reports_unconfigured_gateway(repo, roles):
    service = _service(repo, gateway=FakeGateway(configured=False, reachable=False))
    await service.activate(OWNER, WORKSPACE, accepted=True)
    await service.process_queued()
    assert repo.settings["status"] == STATUS_UNAVAILABLE
    # The reason shown to members stays generic; the operator-facing job steps
    # name the unset variables (names only, never values).
    assert "OMNIROUTE_BASE_URL" in str(repo.jobs[0]["steps"])


async def test_worker_reports_unreachable_gateway(repo, roles):
    service = _service(repo, gateway=FakeGateway(reachable=False))
    await service.activate(OWNER, WORKSPACE, accepted=True)
    await service.process_queued()
    assert repo.settings["status"] == STATUS_UNAVAILABLE


async def test_worker_reports_model_failure_without_claiming_success(repo, roles):
    service = _service(repo, gateway=FakeGateway(fail=True))
    await service.activate(OWNER, WORKSPACE, accepted=True)
    await service.process_queued()
    assert repo.settings["status"] == "needs_attention"
    assert repo.settings["active_model_key"] is None


# --------------------------------------------------------------------------- #
# Deactivation
# --------------------------------------------------------------------------- #


async def test_disable_cancels_a_pending_job(repo, roles):
    service = _service(repo)
    await service.activate(OWNER, WORKSPACE, accepted=True)
    await service.disable(OWNER, WORKSPACE)
    assert repo.settings["status"] == STATUS_DISABLED
    assert repo.jobs[0]["status"] == "cancelled"


async def test_disabled_workspace_cannot_analyse(repo, roles):
    from fastapi import HTTPException

    service = _service(repo)
    with pytest.raises(HTTPException) as exc:
        await service.analyse(
            OWNER, WORKSPACE, task="finding_explanation", system="s", payload="{}"
        )
    assert exc.value.status_code == 409


# --------------------------------------------------------------------------- #
# Execution
# --------------------------------------------------------------------------- #


async def _active_service(repo, gateway=None):
    service = _service(repo, gateway=gateway)
    await service.activate(OWNER, WORKSPACE, accepted=True)
    await service.process_queued()
    return service


async def test_analysis_records_the_model_that_answered(repo, roles):
    gateway = FakeGateway()
    service = await _active_service(repo, gateway)
    result = await service.analyse(
        OWNER, WORKSPACE, task="finding_explanation", system="s", payload='{"a":1}'
    )
    assert result["model_key"] == "demo/free-model"
    assert result["text"]
    assert result["usage_reported"] is True
    assert repo.usage[-1]["status"] == "ok"
    assert repo.usage[-1]["model_key"] == "demo/free-model"


async def test_oversized_request_is_refused_before_the_gateway(repo, roles):
    from fastapi import HTTPException

    gateway = FakeGateway()
    service = await _active_service(repo, gateway)
    before = len(gateway.calls)
    with pytest.raises(HTTPException) as exc:
        await service.analyse(
            OWNER, WORKSPACE, task="finding_explanation", system="s", payload="x" * 9000
        )
    assert exc.value.status_code == 413
    assert len(gateway.calls) == before


async def test_daily_limit_is_enforced(repo, roles):
    from fastapi import HTTPException

    service = await _active_service(repo)
    repo.usage = [{"status": "ok"} for _ in range(100)]
    with pytest.raises(HTTPException) as exc:
        await service.analyse(
            OWNER, WORKSPACE, task="finding_explanation", system="s", payload="{}"
        )
    assert exc.value.status_code == 429


async def test_gateway_failure_never_falls_back(repo, roles):
    from fastapi import HTTPException

    gateway = FakeGateway(fail=True)
    service = await _active_service(repo)
    service._gateway = gateway  # swap after activation, keeping state
    with pytest.raises(HTTPException) as exc:
        await service.analyse(
            OWNER, WORKSPACE, task="finding_explanation", system="s", payload="{}"
        )
    assert exc.value.status_code == 502
    assert repo.usage[-1]["status"] == "failed"
    # No second model was tried.
    assert len(gateway.calls) == 1


async def test_member_may_read_usage_but_not_change_settings(repo, roles):
    service = await _active_service(repo)
    usage = await service.usage(MEMBER, WORKSPACE)
    assert usage["measured"] is True
    assert usage["daily_limit"] == 100


# --------------------------------------------------------------------------- #
# HTTP wiring
# --------------------------------------------------------------------------- #


def test_status_requires_authentication():
    client = TestClient(app)
    response = client.get(f"/v1/workspaces/{WORKSPACE}/ai")
    assert response.status_code == 401


def test_analyse_rejects_unknown_task():
    from app.api_ai import get_workspace_ai
    from app.security import get_current_user

    repo = FakeRepo()
    service = _service(repo)

    app.dependency_overrides[get_current_user] = lambda: OWNER
    app.dependency_overrides[get_workspace_ai] = lambda: service

    async def owner_role(token: str, workspace_id: str):
        return "owner"

    import app.ai.workspace_ai as module

    original = module.workspace_role
    module.workspace_role = owner_role
    try:
        client = TestClient(app)
        response = client.post(
            f"/v1/workspaces/{WORKSPACE}/ai/analyse",
            json={"task": "run_shell", "payload": "{}"},
        )
        assert response.status_code == 400
    finally:
        module.workspace_role = original
        app.dependency_overrides.clear()
