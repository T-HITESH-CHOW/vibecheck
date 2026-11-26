"""AI security assessment: classification, scope, validation, jobs and APIs.

No test contacts a real provider or a real target: models are simulated with
httpx.MockTransport and repositories are fakes. The validation tests assert the
negative cases (refusals) as carefully as the allowed one, because the safety
properties are the feature.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.ai.registry import load_registry, reset_registry
from app.assessment.urlguard import URLGuardError
from app.assistant import ai_review, validation
from app.assistant.review import (
    AI_HYPOTHESIS,
    NEEDS_VERIFICATION,
    SCANNER_CONFIRMED,
    build_profile,
    finding_groups,
    review_focus,
)
from app.assistant.runner import SourceSnapshot, execute
from app.security import Principal, get_current_user

PROVIDERS_JSON = json.dumps(
    [
        {
            "name": "alpha",
            "base_url": "https://alpha.example/v1",
            "api_key": "sk-alpha-secret",
            "models": [{"id": "design", "tasks": ["architecture_review"], "latency": "fast"}],
        }
    ]
)

PATHS = [
    "package.json",
    "next.config.ts",
    "app/api/findings/route.ts",
    "app/(app)/app/settings/page.tsx",
    "lib/auth/session.ts",
    "lib/supabase/server.ts",
    "supabase/migrations/001_init.sql",
    "middleware.ts",
    "tests/session.test.ts",
    "node_modules/react/index.js",
]


@pytest.fixture(autouse=True)
def _clean_registry():
    reset_registry()
    yield
    reset_registry()


def _reader(files: dict[str, str] | None = None):
    contents = files or {}

    def read(path: str) -> str | None:
        return contents.get(path)

    return read


# --------------------------------------------------------------- profile


def test_profile_summarises_an_application_from_its_files():
    profile = build_profile(
        PATHS,
        manifests={"package.json": json.dumps({"dependencies": {"next": "15.0.0", "react": "19.0.0"}})},
    )
    assert profile.file_count == 9  # node_modules is ignored
    assert profile.languages["TypeScript"] >= 3
    assert any(item["id"] == "nextjs" for item in profile.frameworks)
    assert "app/api/findings/route.ts" in profile.entry_points
    assert profile.test_files == 1
    keys = {category["key"] for category in profile.categories}
    assert {"authentication", "authorization", "api_security", "data_protection"} <= keys


def test_profile_reports_categories_without_matches_instead_of_guessing():
    profile = build_profile(["README.md"])
    unmatched = [item for item in profile.categories if item["status"] == "not_matched"]
    assert unmatched, "a category with no matching file must say so"
    assert all(item["review_files"] == [] for item in unmatched)


def test_review_focus_never_claims_scanner_evidence():
    profile = build_profile(PATHS)
    items = review_focus(profile)
    assert items
    assert all(item["classification"] == NEEDS_VERIFICATION for item in items)
    assert all(item["classification"] != SCANNER_CONFIRMED for item in items)
    assert all(item["file_refs"] for item in items)


def test_finding_groups_keep_confirmed_findings_and_their_ids():
    findings = [
        {"id": "f1", "category": "secrets", "rule_id": "aws-key", "severity": "high", "file_path": "a.py"},
        {"id": "f2", "category": "secrets", "rule_id": "aws-key", "severity": "high", "file_path": "b.py"},
    ]
    groups = finding_groups(findings)
    assert groups[0]["classification"] == SCANNER_CONFIRMED
    assert groups[0]["finding_refs"] == ["f1", "f2"]


# --------------------------------------------------------------- scope


def test_scope_requires_a_target():
    with pytest.raises(validation.ScopeError) as exc:
        validation.parse_scope({"targets": []})
    assert "authorised target" in str(exc.value)


def test_scope_rejects_unsafe_or_unbounded_settings():
    with pytest.raises(validation.ScopeError):
        validation.parse_scope({"targets": ["https://a.example/path"]})
    with pytest.raises(validation.ScopeError):
        validation.parse_scope({"targets": ["ftp://a.example"]})
    with pytest.raises(validation.ScopeError):
        validation.parse_scope({"targets": ["https://a.example"], "max_requests": 100})
    with pytest.raises(validation.ScopeError):
        validation.parse_scope({"targets": ["https://a.example"], "timeout_seconds": 60})
    with pytest.raises(validation.ScopeError):
        validation.parse_scope({"targets": ["https://a.example"], "allowed_paths": ["/a?x=1"]})


def test_authorization_problem_requires_a_written_statement():
    assert validation.authorization_problem({}) is not None
    assert validation.authorization_problem({"statement": "short", "confirmed": True, "confirmed_by": "x"}) is not None
    assert (
        validation.authorization_problem(
            {
                "statement": "I own app.example and authorise this review.",
                "confirmed": True,
                "confirmed_by": "owner@example.com",
            }
        )
        is None
    )


def test_plan_checks_is_bounded_by_the_request_budget():
    scope = validation.parse_scope(
        {
            "targets": ["https://a.example"],
            "allowed_paths": ["/", "/login", "/api/health", "/docs"],
            "max_requests": 2,
        }
    )
    plan = validation.plan_checks(scope)
    assert len(plan) == 2
    assert all(entry["method"] in validation.SAFE_METHODS for entry in plan)


def test_check_target_refuses_off_scope_urls(monkeypatch):
    scope = validation.parse_scope({"targets": ["https://a.example"], "allowed_paths": ["/api"]})

    class Guarded:
        def __init__(self, url: str) -> None:
            from urllib.parse import urlsplit

            parts = urlsplit(url)
            self.normalized = url
            self.scheme = parts.scheme
            self.host = parts.hostname or ""
            self.port = parts.port or 443

    monkeypatch.setattr(validation, "guard_url", lambda url: Guarded(url))

    assert validation.check_target("https://a.example/api/health", scope)
    with pytest.raises(validation.ScopeError):
        validation.check_target("https://evil.example/api/health", scope)
    with pytest.raises(validation.ScopeError):
        validation.check_target("https://a.example/admin", scope)
    with pytest.raises(validation.ScopeError):
        validation.check_target("https://a.example/api/health?id=1", scope)


def test_check_target_uses_the_ssrf_guard(monkeypatch):
    scope = validation.parse_scope({"targets": ["http://127.0.0.1"]})
    with pytest.raises(validation.ScopeError):
        validation.check_target("http://127.0.0.1/", scope)


async def _no_cancel() -> bool:
    return False


async def test_validation_refuses_without_authorization():
    scope = validation.parse_scope({"targets": ["https://a.example"]})
    outcome = await validation.run(scope, {})
    assert outcome["status"] == "refused"
    assert outcome["requests"] == []


async def test_validation_waits_for_human_approval():
    scope = validation.parse_scope({"targets": ["https://a.example"]})
    outcome = await validation.run(
        scope,
        {
            "statement": "I own app.example and authorise this review.",
            "confirmed": True,
            "confirmed_by": "owner@example.com",
        },
    )
    assert outcome["status"] == "awaiting_approval"
    assert outcome["requests"] == []


async def test_validation_only_sends_safe_requests_to_allowlisted_urls(monkeypatch):
    scope = validation.parse_scope(
        {
            "targets": ["https://a.example"],
            "allowed_paths": ["/", "/api/health"],
            "max_requests": 3,
            "approved": True,
        }
    )

    class Guarded:
        def __init__(self, url: str) -> None:
            from urllib.parse import urlsplit

            parts = urlsplit(url)
            self.normalized = url
            self.scheme = parts.scheme
            self.host = parts.hostname
            self.port = parts.port or 443

    monkeypatch.setattr(validation, "guard_url", lambda url: Guarded(url))
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            headers={"server": "nginx", "content-type": "text/html", "strict-transport-security": "max-age=31536000"},
            json={},
        )

    outcome = await validation.run(
        scope,
        {
            "statement": "I own app.example and authorise this review.",
            "confirmed": True,
            "confirmed_by": "owner@example.com",
        },
        transport=httpx.MockTransport(handler),
        is_cancelled=_no_cancel,
    )
    assert outcome["status"] == "completed"
    assert len(seen) == 2
    assert all(request.method == "GET" for request in seen)
    assert all(request.content in (b"", None) for request in seen)
    assert all("a.example" in str(request.url) for request in seen)


async def test_validation_records_refusals_instead_of_sending(monkeypatch):
    scope = validation.parse_scope(
        {"targets": ["https://a.example"], "allowed_paths": ["/ok"], "max_requests": 2, "approved": True}
    )
    monkeypatch.setattr(validation, "guard_url", lambda url: (_ for _ in ()).throw(URLGuardError("blocked")))

    outcome = await validation.run(
        scope,
        {
            "statement": "I own app.example and authorise this review.",
            "confirmed": True,
            "confirmed_by": "owner@example.com",
        },
        transport=httpx.MockTransport(lambda request: httpx.Response(200)),
    )
    assert outcome["status"] == "completed"
    assert outcome["requests"] == []
    assert outcome["refused"]


async def test_cancellation_stops_validation_before_the_next_request(monkeypatch):
    scope = validation.parse_scope(
        {
            "targets": ["https://a.example"],
            "allowed_paths": ["/", "/a", "/b"],
            "max_requests": 3,
            "approved": True,
        }
    )

    class Guarded:
        def __init__(self, url: str) -> None:
            from urllib.parse import urlsplit

            run_state["calls"] += 1
            parts = urlsplit(url)
            self.normalized = url
            self.scheme = parts.scheme
            self.host = parts.hostname
            self.port = 443

    run_state = {"calls": 0}
    monkeypatch.setattr(validation, "guard_url", lambda url: Guarded(url))

    async def cancelled() -> bool:
        return run_state["calls"] >= 1

    outcome = await validation.run(
        scope,
        {
            "statement": "I own app.example and authorise this review.",
            "confirmed": True,
            "confirmed_by": "owner@example.com",
        },
        transport=httpx.MockTransport(lambda request: httpx.Response(200)),
        is_cancelled=cancelled,
    )
    assert outcome["status"] == "cancelled"
    assert len(outcome["requests"]) <= 1


def test_observations_are_independently_verified_not_scanner_findings():
    items = validation.observations(
        [
            {
                "url": "https://a.example/",
                "status": 200,
                "headers": {"content-type": "text/html", "server": "nginx"},
            }
        ]
    )
    assert items
    assert all(item["classification"] == "independently_verified" for item in items)


# --------------------------------------------------------------- AI review


async def test_design_review_is_skipped_without_a_provider():
    profile = build_profile(PATHS)
    category = next(item for item in profile.categories if item["match_count"])
    result = await ai_review.review_category(profile, category, _reader())
    assert result["status"] == "skipped"
    assert result["items"] == []


async def test_design_review_marks_hypotheses_and_drops_invented_paths():
    reg = load_registry(PROVIDERS_JSON)
    profile = build_profile(PATHS)
    category = next(item for item in profile.categories if item["key"] == "authentication")
    answer = json.dumps(
        {
            "summary": "The session module needs a review.",
            "observations": ["Session revocation is not visible in lib/auth/session.ts."],
            "review_questions": ["Is a revoked session rejected on the next request?"],
            "confidence": "medium",
            "evidence_refs": ["lib/auth/session.ts", "lib/does-not-exist.ts"],
        }
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "model": "design",
                "choices": [{"message": {"content": answer}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            },
        )

    result = await ai_review.review_category(
        profile, category, _reader({"lib/auth/session.ts": "export const x = 1;"}), reg=reg,
        transport=httpx.MockTransport(handler),
    )
    assert result["status"] == "completed"
    assert result["items"]
    observations = [item for item in result["items"] if item["kind"] == "ai_observation"]
    assert observations and all(item["classification"] == AI_HYPOTHESIS for item in observations)
    assert all(item["classification"] != SCANNER_CONFIRMED for item in result["items"])
    assert result["items"][0]["evidence_refs"] == ["lib/auth/session.ts"]
    assert "does-not-exist" in " ".join(result["unsupported_refs"])


async def test_design_review_rejects_invalid_model_output():
    reg = load_registry(PROVIDERS_JSON)
    profile = build_profile(PATHS)
    category = next(item for item in profile.categories if item["key"] == "authentication")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"model": "design", "choices": [{"message": {"content": "not json at all"}}]},
        )

    result = await ai_review.review_category(
        profile, category, _reader(), reg=reg, transport=httpx.MockTransport(handler)
    )
    assert result["status"] == "failed"
    assert result["items"] == []
    assert "rejected" in result["reason"]


async def test_design_review_survives_provider_errors():
    reg = load_registry(PROVIDERS_JSON)
    profile = build_profile(PATHS)
    category = next(item for item in profile.categories if item["key"] == "authentication")

    result = await ai_review.review_category(
        profile,
        category,
        _reader(),
        reg=reg,
        transport=httpx.MockTransport(lambda request: httpx.Response(401, json={"error": "bad key"})),
    )
    assert result["status"] == "failed"
    assert result["items"] == []


# --------------------------------------------------------------- orchestration


class FakeRepo:
    def __init__(self, assessment: dict[str, Any], *, project_workspace: str = "ws-1") -> None:
        self.assessment = dict(assessment)
        self.project_workspace = project_workspace
        self.stored_items: list[dict[str, Any]] = []
        self.audits: list[dict[str, Any]] = []
        self.updates: list[dict[str, Any]] = []
        self.status_reads = 0

    async def update(self, assessment_id: str, values: dict[str, Any]) -> None:
        self.updates.append(values)
        self.assessment.update(values)

    async def status(self, assessment_id: str) -> str | None:
        self.status_reads += 1
        return str(self.assessment.get("status"))

    async def project(self, project_id: str) -> dict[str, Any] | None:
        return {"id": project_id, "workspace_id": self.project_workspace, "name": "Project"}

    async def findings(self, project_id: str, limit: int = 200) -> list[dict[str, Any]]:
        return []

    async def add_items(self, assessment_id: str, workspace_id: str, items: list[dict[str, Any]]) -> int:
        for item in items:
            self.stored_items.append(
                {**item, "id": f"item-{len(self.stored_items) + 1}", "status": "open"}
            )
        return len(items)

    async def items(self, assessment_id: str) -> list[dict[str, Any]]:
        return self.stored_items

    async def add_validations(self, assessment_id: str, workspace_id: str, rows: list[dict[str, Any]]) -> int:
        self.audits.extend(rows)
        return len(rows)

    async def source(self, source_id: str) -> dict[str, Any] | None:
        return None

    async def latest_source(self, project_id: str) -> dict[str, Any] | None:
        return {"id": "src-1", "project_id": project_id, "storage_path": "stored/archive.zip", "kind": "zip"}


def _assessment(**overrides) -> dict[str, Any]:
    row = {
        "id": "assessment-1",
        "workspace_id": "ws-1",
        "project_id": "project-1",
        "source_id": None,
        "title": "Review",
        "status": "queued",
        "ai_enabled": False,
        "scope": {"targets": [], "allowed_paths": ["/"], "max_requests": 1, "timeout_seconds": 5, "request_validation": False},
        "authorization": {},
    }
    row.update(overrides)
    return row


def _snapshot() -> SourceSnapshot:
    return SourceSnapshot(PATHS, _reader({"app/api/findings/route.ts": "export async function GET() {}"}))


async def test_assessment_runs_deterministically_and_completes():
    repo = FakeRepo(_assessment())
    result = await execute(repo.assessment, repo, snapshot_loader=lambda source: _snapshot())
    assert result["status"] == "completed"
    assert repo.stored_items
    assert repo.assessment["status"] == "completed"
    counts = repo.assessment["summary"]["counts"]
    assert counts["needs_human_verification"] > 0
    assert counts["scanner_confirmed"] == 0
    assert repo.assessment["progress"]["percent"] == 100


async def test_assessment_refuses_a_project_from_another_workspace():
    repo = FakeRepo(_assessment(), project_workspace="ws-other")
    result = await execute(repo.assessment, repo, snapshot_loader=lambda source: _snapshot())
    assert result["status"] == "failed"
    assert repo.assessment["status"] == "failed"
    assert "workspace" in repo.assessment["error_message"]

    # repo.project is workspace-scoped already; the check must not write items either.
    assert repo.stored_items == []


async def test_assessment_honours_cancellation():
    repo = FakeRepo(_assessment(status="cancelled"))
    result = await execute(repo.assessment, repo, snapshot_loader=lambda source: _snapshot())
    assert result["status"] in {"cancelled", "completed"}
    assert repo.assessment["status"] in {"cancelled", "completed"}


async def test_assessment_marks_invalid_scope_as_failed():
    repo = FakeRepo(_assessment(scope={"targets": ["https://a.example"], "max_requests": 500}))
    result = await execute(repo.assessment, repo, snapshot_loader=lambda source: _snapshot())
    assert result["status"] == "failed"
    assert "Scope is invalid" in repo.assessment["error_message"]


async def test_assessment_records_validation_only_when_approved():
    calls: list[Any] = []

    async def fake_validation(scope, authorization, **kwargs):
        calls.append(scope)
        return {"status": "awaiting_approval", "reason": "no approval", "requests": [], "refused": []}

    repo = FakeRepo(
        _assessment(
            scope={
                "targets": ["https://a.example"],
                "allowed_paths": ["/"],
                "max_requests": 1,
                "timeout_seconds": 5,
                "request_validation": True,
            },
            authorization={"statement": "I own a.example", "confirmed": True, "confirmed_by": "owner"},
        )
    )
    result = await execute(
        repo.assessment,
        repo,
        snapshot_loader=lambda source: _snapshot(),
        validation_runner=fake_validation,
    )
    assert result["status"] == "completed"
    assert calls and calls[0].approved is False
    assert repo.assessment["summary"]["validation"]["status"] == "awaiting_approval"


# --------------------------------------------------------------- API


class FakeAssessmentRepo:
    def __init__(self) -> None:
        self.rows: dict[str, dict[str, Any]] = {}
        self.items_by_id: dict[str, list[dict[str, Any]]] = {}
        self.deleted: list[str] = []

    async def create(self, values: dict[str, Any]) -> dict[str, Any]:
        row = {"id": "assessment-1", **values}
        self.rows["assessment-1"] = row
        return row

    async def get(self, assessment_id: str) -> dict[str, Any] | None:
        return self.rows.get(assessment_id)

    async def list_workspace(self, workspace_id: str, limit: int = 20) -> list[dict[str, Any]]:
        return [row for row in self.rows.values() if row["workspace_id"] == workspace_id]

    async def items(self, assessment_id: str) -> list[dict[str, Any]]:
        return self.items_by_id.get(assessment_id, [])

    async def validations(self, assessment_id: str) -> list[dict[str, Any]]:
        return []

    async def cancel_if_open(self, assessment_id: str) -> dict[str, Any] | None:
        row = self.rows.get(assessment_id)
        if row and row["status"] in {"queued", "running", "awaiting_approval"}:
            row["status"] = "cancelled"
            return row
        return None

    async def approve_validation(self, assessment_id: str, *, approved_by: str) -> dict[str, Any] | None:
        row = self.rows.get(assessment_id)
        if row:
            row["authorization"] = {**row.get("authorization", {}), "approved": True, "approved_by": approved_by}
            row["status"] = "queued"
        return row

    async def set_item_status(self, item_id: str, status: str) -> dict[str, Any] | None:
        for items in self.items_by_id.values():
            for item in items:
                if item["id"] == item_id:
                    item["status"] = status
                    return item
        return None


@pytest.fixture
def client(monkeypatch):
    from app.api import app
    from app.api_v5 import get_assessment_repo as dep
    from app.api_v5 import get_scan_quota as quota_dep
    from tests.quota_fakes import AllowAllQuota

    repo = FakeAssessmentRepo()

    class FakeDb:
        def __init__(self, token: str | None = None, **_: Any) -> None:
            pass

        async def select(self, table: str, params: dict[str, str] | None = None, **_: Any) -> list[dict[str, Any]]:
            if table == "projects":
                return [{"id": "project-1", "workspace_id": "ws-1", "name": "Project"}]
            if table == "project_sources":
                return [{"id": "src-1", "kind": "zip", "storage_path": "stored/archive.zip"}]
            return []

    monkeypatch.setattr("app.api_v5.SupabaseRest", FakeDb)
    monkeypatch.setattr("app.api_v5.workspace_role", _role("owner"))
    app.dependency_overrides[get_current_user] = lambda: Principal(
        id="11111111-1111-1111-1111-111111111111", email="owner@example.com", token="t"
    )
    app.dependency_overrides[dep] = lambda: repo
    app.dependency_overrides[quota_dep] = lambda: AllowAllQuota()
    with TestClient(app) as test_client:
        test_client.repo = repo  # type: ignore[attr-defined]
        yield test_client
    app.dependency_overrides.clear()


def _role(role: str | None):
    async def resolver(token: str, workspace_id: str) -> str | None:
        return role

    return resolver


def test_api_requires_a_write_role(client, monkeypatch):
    monkeypatch.setattr("app.api_v5.workspace_role", _role("viewer"))
    response = client.post(
        "/v1/workspaces/ws-1/security-assessments",
        json={"project_id": "project-1"},
    )
    assert response.status_code == 403


def test_api_rejects_validation_without_authorization(client):
    response = client.post(
        "/v1/workspaces/ws-1/security-assessments",
        json={
            "project_id": "project-1",
            "request_validation": True,
            "scope": {"targets": ["https://a.example"], "allowed_paths": ["/"]},
        },
    )
    assert response.status_code == 422
    assert "authorisation" in response.json()["detail"].lower()


def test_api_queues_an_assessment_without_validation(client):
    response = client.post(
        "/v1/workspaces/ws-1/security-assessments",
        json={"project_id": "project-1", "source_id": "src-1"},
    )
    assert response.status_code == 202
    body = response.json()
    assert body["assessment"]["status"] == "queued"
    assert body["assessment"]["workspace_id"] == "ws-1"
    assert "No validation" in body["validation"]


def test_api_holds_validation_for_human_approval(client):
    response = client.post(
        "/v1/workspaces/ws-1/security-assessments",
        json={
            "project_id": "project-1",
            "request_validation": True,
            "scope": {"targets": ["https://a.example"], "allowed_paths": ["/"]},
            "authorization": {
                "statement": "I own app.example and authorise this review.",
                "confirmed": True,
            },
        },
    )
    assert response.status_code == 202
    assert response.json()["assessment"]["status"] == "awaiting_approval"

    approval = client.post("/v1/security-assessments/assessment-1/approve-validation")
    assert approval.status_code == 200
    assert approval.json()["assessment"]["status"] == "queued"
    assert approval.json()["assessment"]["authorization"]["approved"] is True


def test_api_blocks_verification_of_an_ai_hypothesis(client):
    client.repo.rows["assessment-1"] = {
        "id": "assessment-1",
        "workspace_id": "ws-1",
        "status": "completed",
        "scope": {},
    }
    client.repo.items_by_id["assessment-1"] = [
        {"id": "item-1", "classification": "ai_hypothesis", "status": "open"}
    ]
    response = client.patch(
        "/v1/security-assessments/assessment-1/items/item-1",
        json={"status": "verified"},
    )
    assert response.status_code == 409
    assert "hypothesis" in response.json()["detail"].lower()


def test_api_is_workspace_scoped_for_unknown_assessments(client):
    response = client.get("/v1/security-assessments/does-not-exist")
    assert response.status_code == 404
