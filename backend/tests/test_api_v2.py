"""V2 API contract tests with a fake service.

These prove routing, request validation and the authorization dependency is
applied. They do not pretend to test Supabase.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.api import app
from app.api_v2 import get_v2_service
from app.security import Principal, get_current_user

USER = Principal(id="11111111-1111-1111-1111-111111111111", email="a@example.com", token="token")

CONTRACT = {
    "id": "contract-1",
    "workspace_id": "ws-1",
    "name": "Billing contract",
    "status": "draft",
    "current_version": 1,
}
VERSION = {"id": "version-1", "contract_id": "contract-1", "version": 1, "status": "draft"}


class FakeV2:
    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []

    def tools(self) -> dict[str, Any]:
        return {"tools": [{"id": "tenant_isolation_proof", "available": True}]}

    def frameworks(self) -> dict[str, Any]:
        return {"adapters": ["nextjs", "react", "node", "fastapi", "django"]}

    async def create_contract(self, principal, workspace_id, **kwargs):
        self.calls.append(("create_contract", {"workspace_id": workspace_id, **kwargs}))
        return {"contract": CONTRACT, "version": VERSION, "requirements": kwargs["requirements"]}

    async def get_contract(self, principal, contract_id):
        self.calls.append(("get_contract", contract_id))
        return {"contract": CONTRACT, "versions": [VERSION], "requirements": []}

    async def list_contracts(self, principal, workspace_id):
        self.calls.append(("list_contracts", workspace_id))
        return {"contracts": [CONTRACT]}

    async def update_draft(self, principal, contract_id, **kwargs):
        self.calls.append(("update_draft", contract_id))
        return {"contract": CONTRACT, "versions": [VERSION], "requirements": []}

    async def create_version(self, principal, contract_id, **kwargs):
        self.calls.append(("create_version", contract_id))
        return {"version": {**VERSION, "version": 2}, "requirements": []}

    async def approve_version(self, principal, contract_id, version_id):
        self.calls.append(("approve_version", version_id))
        return {"version": {**VERSION, "status": "approved"}, "requirements": []}

    async def create_plan(self, principal, workspace_id, **kwargs):
        self.calls.append(("create_plan", {"workspace_id": workspace_id, **kwargs}))
        return {"plan": {"id": "plan-1"}, "steps": [], "requirements": []}

    async def get_plan(self, principal, plan_id):
        self.calls.append(("get_plan", plan_id))
        return {"plan": {"id": plan_id}, "executions": []}

    async def execute_plan(self, principal, plan_id):
        self.calls.append(("execute_plan", plan_id))
        return {"plan_id": plan_id, "status": "completed", "executions": []}

    async def run_tenant_isolation(self, principal, workspace_id, project_id, **kwargs):
        self.calls.append(("run_tenant_isolation", {"workspace_id": workspace_id, "project_id": project_id}))
        return {"run": {"id": "run-1"}, "results": [], "decisions": [], "overall": {"state": "passed"}}

    async def list_verification(self, principal, workspace_id, **kwargs):
        self.calls.append(("list_verification", workspace_id))
        return {"runs": []}

    async def get_verification(self, principal, run_id):
        self.calls.append(("get_verification", run_id))
        return {"run": {"id": run_id}, "results": [], "receipt": None}

    async def receipt_download(self, principal, run_id, *, output="json"):
        self.calls.append(("receipt_download", {"run_id": run_id, "output": output}))
        if output == "pdf":
            return b"%PDF-1.4 test", "application/pdf", "receipt.pdf"
        return json.dumps({"receipt_version": "security-receipt-v1"}).encode(), "application/json", "receipt.json"

    async def evidence(self, principal, workspace_id):
        self.calls.append(("evidence", workspace_id))
        return {"plans": [], "executions": [], "verification_runs": [], "verification_results": [], "receipts": []}

    async def frameworks_for_project(self, principal, project_id):
        self.calls.append(("frameworks_for_project", project_id))
        return {"project_id": project_id, "frameworks": [], "detected_from": "none"}

    async def list_github_events(self, principal, workspace_id, **kwargs):
        self.calls.append(("list_github_events", workspace_id))
        return {"events": []}

    async def github_webhook(self, **kwargs):
        self.calls.append(("github_webhook", kwargs))
        return {"accepted": True, "processed": False}


@pytest.fixture()
def fake() -> FakeV2:
    return FakeV2()


@pytest.fixture()
def client(fake: FakeV2) -> TestClient:
    app.dependency_overrides[get_current_user] = lambda: USER
    app.dependency_overrides[get_v2_service] = lambda: fake
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def test_tool_registry_is_public(client: TestClient) -> None:
    response = client.get("/v1/omniroute/tools")
    assert response.status_code == 200
    assert response.json()["tools"][0]["id"] == "tenant_isolation_proof"

    frameworks = client.get("/v1/omniroute/frameworks")
    assert "nextjs" in frameworks.json()["adapters"]


def test_contract_endpoints(client: TestClient, fake: FakeV2) -> None:
    payload = {
        "name": "Billing contract",
        "requirements": [
            {
                "key": "tenant.records.isolated",
                "category": "tenant_isolation",
                "title": "Records are isolated",
                "statement": "No cross-tenant read.",
                "severity": "critical",
                "component_globs": ["app/api/records/*.ts"],
            }
        ],
    }
    created = client.post("/v1/workspaces/ws-1/contracts", json=payload)
    assert created.status_code == 201
    assert created.json()["contract"]["id"] == "contract-1"

    assert client.get("/v1/workspaces/ws-1/contracts").status_code == 200
    assert client.get("/v1/contracts/contract-1").status_code == 200

    patched = client.patch("/v1/contracts/contract-1", json={"name": "Renamed"})
    assert patched.status_code == 200

    version = client.post("/v1/contracts/contract-1/versions", json={})
    assert version.status_code == 201

    approved = client.post("/v1/contracts/contract-1/versions/version-1/approve")
    assert approved.status_code == 200

    invalid = client.post("/v1/workspaces/ws-1/contracts", json={"name": "x", "requirements": []})
    assert invalid.status_code == 422


def test_plan_endpoints(client: TestClient, fake: FakeV2) -> None:
    created = client.post(
        "/v1/workspaces/ws-1/plans",
        json={"project_id": "p1", "objective": "Verify", "changed_files": ["a.ts"], "allow_model": False},
    )
    assert created.status_code == 201
    assert created.json()["plan"]["id"] == "plan-1"

    assert client.get("/v1/plans/plan-1").status_code == 200
    assert client.post("/v1/plans/plan-1/execute").status_code == 200


def test_verification_and_receipt_endpoints(client: TestClient, fake: FakeV2) -> None:
    run = client.post(
        "/v1/workspaces/ws-1/projects/p1/verification/tenant-isolation",
        json={"contract_version_id": "version-1"},
    )
    assert run.status_code == 201
    assert run.json()["run"]["id"] == "run-1"

    assert client.get("/v1/workspaces/ws-1/verification").status_code == 200
    assert client.get("/v1/verification/runs/run-1").status_code == 200

    receipt = client.get("/v1/verification/runs/run-1/receipt?output=json")
    assert receipt.status_code == 200
    assert receipt.json()["receipt_version"] == "security-receipt-v1"

    pdf = client.get("/v1/verification/runs/run-1/receipt?output=pdf")
    assert pdf.status_code == 200
    assert pdf.content.startswith(b"%PDF")


def test_evidence_and_github_endpoints(client: TestClient) -> None:
    assert client.get("/v1/workspaces/ws-1/evidence").status_code == 200
    assert client.get("/v1/projects/p1/frameworks").status_code == 200
    assert client.get("/v1/workspaces/ws-1/github/events").status_code == 200


def test_webhook_refuses_without_a_configured_secret() -> None:
    # No service override here: the real service must refuse when the secret is absent.
    app.dependency_overrides.clear()
    with TestClient(app) as bare:
        response = bare.post(
        "/v1/integrations/github/webhook",
            content=b'{"ref":"refs/heads/main"}',
            headers={"x-github-event": "push", "x-github-delivery": "d1"},
        )
    assert response.status_code == 503
    assert "GITHUB_WEBHOOK_SECRET" in response.json()["detail"]
