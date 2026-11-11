"""Security Receipt rendering and GitHub change intelligence."""

from __future__ import annotations

import hashlib
import hmac
import json

from app.github_intel import normalize_event, security_impact, should_plan
from app.integrations.github import verify_webhook_signature
from app.receipts import build_receipt, render_html, render_json, render_pdf

RECEIPT = build_receipt(
    workspace={"id": "w1", "name": "Workspace A"},
    project={"id": "p1", "name": "Billing", "repository_url": "https://github.com/acme/billing"},
    contract={
        "contract_id": "c1",
        "version": 2,
        "approved_at": "2026-11-10T00:00:00Z",
        "requirements": [{"key": "tenant.records.isolated", "category": "tenant_isolation"}],
    },
    run={"id": "r1", "commit_ref": "abc123", "completed_at": "2026-11-11T00:00:00Z"},
    results=[
        {
            "scenario_key": "isolation.a_denied_b_data",
            "status": "passed",
            "expected": "denied",
            "actual": "denied",
            "evidence": {"detail": "denied"},
        }
    ],
    executions=[
        {"tool": "tenant_isolation_proof", "status": "completed", "attempts": 1, "detail": "7/7 scenarios"},
        {"tool": "semgrep", "status": "skipped", "detail": "not installed"},
    ],
    decisions=[{"requirement_key": "tenant.records.isolated", "state": "passed", "reason": "evidence"}],
    overall={"state": "passed", "reason": "1 passed"},
    limitations=["Synthetic fixture only."],
)


def test_receipt_document_has_required_sections() -> None:
    data = RECEIPT.as_dict()
    assert data["contract"]["version"] == 2
    assert data["commit_ref"] == "abc123"
    assert data["executed_checks"][0]["tool"] == "tenant_isolation_proof"
    assert data["not_executed_checks"][0]["tool"] == "semgrep"
    assert data["decisions"][0]["state"] == "passed"
    assert data["overall"]["state"] == "passed"
    assert "Synthetic fixture only." in data["limitations"]
    assert data["honesty"]


def test_receipt_renderers_produce_real_artifacts() -> None:
    payload = json.loads(render_json(RECEIPT))
    assert payload["receipt_version"] == "security-receipt-v1"

    page = render_html(RECEIPT)
    assert "<html" in page and "tenant.records.isolated" in page
    assert "skipped" in page

    pdf = render_pdf(RECEIPT)
    assert pdf.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf


PUSH = {
    "ref": "refs/heads/main",
    "after": "deadbeef",
    "repository": {"full_name": "acme/billing"},
    "sender": {"login": "dev"},
    "commits": [
        {"added": ["app/api/records/list.ts"], "modified": ["app/api/records/read.ts"], "removed": []}
    ],
}


def test_normalize_push_event() -> None:
    change = normalize_event("push", PUSH, "delivery-1")
    assert change is not None
    assert change.repository == "acme/billing"
    assert change.commit_sha == "deadbeef"
    assert set(change.changed_files) == {"app/api/records/list.ts", "app/api/records/read.ts"}


def test_normalize_pull_request_and_unknown_events() -> None:
    payload = {
        "action": "synchronize",
        "repository": {"full_name": "acme/billing"},
        "files": ["app/api/records/read.ts"],
        "pull_request": {"number": 12, "title": "Tenant filter", "base": {"ref": "main"}, "head": {"sha": "cafe"}},
    }
    change = normalize_event("pull_request", payload, "delivery-2")
    assert change is not None
    assert change.pull_request == 12
    assert change.changed_files == ["app/api/records/read.ts"]
    assert normalize_event("issues", payload) is None


def test_impact_maps_changed_files_to_requirements() -> None:
    requirements = [
        {
            "key": "tenant.records.isolated",
            "category": "tenant_isolation",
            "component_globs": ["app/api/records/*.ts"],
        }
    ]
    impact = security_impact(["app/api/records/read.ts", "README.md"], requirements)
    assert impact["requires_assessment"] is True
    assert impact["impacted_requirements"][0]["requirement_key"] == "tenant.records.isolated"
    assert "README.md" in impact["unmapped_files"]
    assert should_plan(impact) is True

    quiet = security_impact(["docs/readme.md"], requirements)
    assert quiet["requires_assessment"] is False
    assert should_plan(quiet) is False


def test_webhook_signature_verification() -> None:
    body = b'{"ref":"refs/heads/main"}'
    secret = "test-secret"
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    assert verify_webhook_signature(secret, body, f"sha256={digest}") is True
    assert verify_webhook_signature(secret, body, "sha256=deadbeef") is False
    assert verify_webhook_signature("", body, f"sha256={digest}") is False
    assert verify_webhook_signature(secret, body, None) is False
