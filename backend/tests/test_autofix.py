"""AutoFix tests.

Two groups:

* pure checks — diff parsing/application, secret and control detection, syntax,
  grounding rules, eligibility, archive reads;
* API contract checks with a fake service, proving the routes exist and that an
  approval without `confirm: true` is refused.

No test here needs GitHub, OmniRoute or Supabase.
"""

from __future__ import annotations

import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from app.api import app
from app.api_v3 import get_autofix_service
from app.autofix.context import (
    extract_related_paths,
    eligibility_reason,
    file_from_archive,
    redact_code,
    repository_from_source,
)
from app.autofix.generation import GenerationUnavailable, validate_generated_diff
from app.autofix.patch import (
    FileExpectation,
    PatchError,
    apply_file_patch,
    parse_unified_diff,
    sha256_text,
    syntax_check,
    validate_patch,
)
from app.autofix.reasoning import deterministic_reasoning, parse_reasoning
from app.autofix.service import AutofixService
from app.security import Principal, get_current_user

USER = Principal(id="11111111-1111-1111-1111-111111111111", email="a@example.com", token="token")

ORIGINAL = "\n".join(
    [
        "import os",
        "API_KEY = os.environ.get('API_KEY')",
        "def run(query):",
        "    cursor.execute('SELECT * FROM t WHERE id = %s', (query,))",
        "    return cursor.fetchone()",
    ]
)

DIFF = "\n".join(
    [
        "--- a/app/db.py",
        "+++ b/app/db.py",
        "@@ -1,5 +1,7 @@",
        " import os",
        " API_KEY = os.environ.get('API_KEY')",
        " def run(query):",
        "+    if query is None:",
        "+        raise ValueError('query is required')",
        "     cursor.execute('SELECT * FROM t WHERE id = %s', (query,))",
        "     return cursor.fetchone()",
    ]
)


def expectations(content: str = ORIGINAL, path: str = "app/db.py") -> list[FileExpectation]:
    return [FileExpectation(path=path, content=content, sha256=sha256_text(content))]


class FakeContext:
    """Minimal stand-in for FindingContext."""

    def __init__(self) -> None:
        self.finding = {
            "id": "finding-1",
            "title": "SQL injection",
            "description": "Query built from user input",
            "severity": "high",
            "confidence": "high",
            "scanner": "semgrep",
            "rule_id": "python.lang.security.audit.sqli",
            "file_path": "app/db.py",
            "line_start": 4,
            "category": "injection",
            "remediation": "Use a parameterized query.",
        }
        self.evidence = [
            {"id": "ev-1", "kind": "scanner_output", "file_path": "app/db.py", "line_start": 4, "snippet": "cursor.execute(...)"}
        ]
        self.limitations: list[str] = []
        self.files = [{"path": "app/db.py", "content": ORIGINAL}]

    def as_prompt_payload(self):
        return {"finding": self.finding, "evidence": self.evidence, "files": self.files}


# ------------------------------------------------------------------ diffs


def test_diff_applies_to_the_pinned_original():
    files = parse_unified_diff(DIFF)
    assert [file.path for file in files] == ["app/db.py"]
    patched = apply_file_patch(ORIGINAL, files[0])
    assert "if query is None:" in patched
    assert patched.endswith("return cursor.fetchone()")


def test_context_mismatch_is_a_conflict():
    changed = ORIGINAL.replace("return cursor.fetchone()", "return cursor.fetchall()")
    files = parse_unified_diff(DIFF)
    with pytest.raises(PatchError) as exc:
        apply_file_patch(changed, files[0])
    assert exc.value.code == "conflict"


def test_path_traversal_is_refused():
    with pytest.raises(PatchError) as exc:
        parse_unified_diff("--- a/../../etc/passwd\n+++ b/../../etc/passwd\n@@ -1 +1 @@\n-x\n+y")
    assert exc.value.code == "path_traversal"


def test_hunk_counts_must_match_the_body():
    bad = "\n".join(
        ["--- a/app/db.py", "+++ b/app/db.py", "@@ -1,4 +1,4 @@", " import os", " API_KEY = os.environ.get('API_KEY')"]
    )
    files = parse_unified_diff(bad)
    with pytest.raises(PatchError) as exc:
        apply_file_patch(ORIGINAL, files[0])
    assert exc.value.code in {"bad_counts", "conflict"}


def test_validation_rejects_a_secret_in_added_lines():
    diff = "\n".join(
        [
            "--- a/app/db.py",
            "+++ b/app/db.py",
            "@@ -1,2 +1,3 @@",
            " import os",
            '+GITHUB = "ghp_abcdefghijklmnopqrstuvwxyz0123"',
            " API_KEY = os.environ.get('API_KEY')",
        ]
    )
    result = validate_patch(diff, expectations())
    secret_check = next(check for check in result.checks if check["check"] == "secrets")
    assert secret_check["status"] == "failed"
    assert result.approvable is False


def test_validation_blocks_removing_an_authorization_check():
    diff = "\n".join(
        [
            "--- a/app/db.py",
            "+++ b/app/db.py",
            "@@ -1,2 +1,1 @@",
            "-API_KEY = os.environ.get('API_KEY')",
            " import os",
        ]
    )
    # The removed line is not a control; swap in one that is.
    protected = "def run(query):\n    require_role(user, 'admin')\n    return query"
    diff = "\n".join(
        [
            "--- a/app/db.py",
            "+++ b/app/db.py",
            "@@ -1,3 +1,2 @@",
            " def run(query):",
            "-    require_role(user, 'admin')",
            "     return query",
        ]
    )
    result = validate_patch(diff, expectations(protected))
    control = next(check for check in result.checks if check["check"] == "security_controls")
    assert control["status"] == "failed"
    assert result.approvable is False


def test_files_outside_the_assessed_source_are_refused():
    result = validate_patch(DIFF, expectations(), allowed_paths={"other/file.py"})
    scope = next(check for check in result.checks if check["check"] == "files_scope")
    assert scope["status"] == "failed"


def test_python_syntax_error_is_detected():
    diff = "\n".join(
        [
            "--- a/app/db.py",
            "+++ b/app/db.py",
            "@@ -3,2 +3,3 @@",
            " def run(query):",
            "+    if query is None",
            "     cursor.execute('SELECT * FROM t WHERE id = %s', (query,))",
        ]
    )
    result = validate_patch(diff, expectations())
    syntax = next(check for check in result.checks if check["check"] == "syntax")
    assert syntax["status"] == "failed"


def test_unverified_language_reports_not_run():
    status, detail = syntax_check("src/app.ts", "const x = ;")
    assert status == "not_run"
    assert "No JavaScript/TypeScript parser" in detail


def test_rescan_failure_makes_the_proposal_unapprovable():
    result = validate_patch(
        DIFF,
        expectations(),
        rescan=lambda patched: {
            "still_detected": True,
            "new_findings": 0,
            "detail": "rule still fires",
        },
    )
    rescan = next(check for check in result.checks if check["check"] == "finding_rescan")
    assert rescan["status"] == "failed"
    assert result.approvable is False
    assert result.as_dict()["verified"] is False


def test_validation_is_never_reported_as_verified():
    result = validate_patch(DIFF, expectations())
    payload = result.as_dict()
    assert payload["verified"] is False
    unit = next(check for check in payload["checks"] if check["check"] == "unit_tests")
    assert unit["status"] == "not_run"


# --------------------------------------------------------------- generation


def test_generated_diff_must_be_parseable():
    with pytest.raises(GenerationUnavailable):
        validate_generated_diff("here is a fix", {"app/db.py"})


def test_generated_diff_must_stay_within_supplied_files():
    with pytest.raises(GenerationUnavailable) as exc:
        validate_generated_diff(DIFF, {"other.py"})
    assert exc.value.reason == "out_of_scope"


# ---------------------------------------------------------------- reasoning


def test_deterministic_reasoning_invents_nothing():
    result = deterministic_reasoning(FakeContext())
    assert result["ai_available"] is False
    assert result["status"] == "deterministic"
    assert "scanner_confirmed" in result["labels"]
    assert result["evidence_refs"] == ["ev-1"]
    assert result["sections"]["impact"] == ""


def test_unsupported_evidence_references_are_dropped_and_flagged():
    raw = (
        '{"plain":"x","technical":"y","root_cause":"z","affected_component":"app/db.py",'
        '"impact":"i","confidence":"high","uncertainty":"u","remediation":"r",'
        '"verification":"v","evidence_refs":["ev-1","ev-made-up"],"related_finding_refs":["nope"]}'
    )
    result = parse_reasoning(
        raw, evidence_ids={"ev-1"}, finding_ids={"finding-1"}, model="m", context=FakeContext()
    )
    assert result["evidence_refs"] == ["ev-1"]
    assert result["unsupported_refs"] == ["ev-made-up", "nope"]
    assert "needs_manual_review" in result["labels"]


def test_model_output_without_supporting_evidence_is_marked_insufficient():
    raw = (
        '{"plain":"x","technical":"y","root_cause":"z","affected_component":"",'
        '"impact":"i","confidence":"high","uncertainty":"","remediation":"","verification":"",'
        '"evidence_refs":[]}'
    )
    result = parse_reasoning(
        raw, evidence_ids={"ev-1"}, finding_ids=set(), model="m", context=FakeContext()
    )
    assert "insufficient_evidence" in result["labels"]


# ----------------------------------------------------------------- context


def test_eligibility_requires_location_and_evidence():
    ok, reason = eligibility_reason({"file_path": None}, [{"id": "e"}], {"kind": "github"})
    assert ok is False and "source location" in reason

    ok, reason = eligibility_reason({"file_path": "a.py"}, [], None)
    assert ok is False and "evidence" in reason

    ok, _ = eligibility_reason({"file_path": "a.py"}, [{"id": "e"}], {"kind": "github"})
    assert ok is True


def test_url_only_source_is_not_fixable():
    ok, reason = eligibility_reason({"file_path": "a.py"}, [{"id": "e"}], {"kind": "url"})
    assert ok is False
    assert "URL" in reason


def test_repository_reference_parses_stored_metadata_and_labels():
    ref = repository_from_source(
        {
            "id": "s1",
            "kind": "github",
            "metadata": {"owner": "acme", "repo": "widgets", "commit_sha": "abc123", "ref": "main"},
        }
    )
    assert ref and ref.owner == "acme" and ref.commit_sha == "abc123"

    legacy = repository_from_source({"id": "s2", "kind": "github", "label": "acme/widgets@release"})
    assert legacy and legacy.owner == "acme" and legacy.ref == "release"


def test_archive_read_handles_github_root_folder():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("acme-widgets-abc/app/db.py", ORIGINAL)
    assert file_from_archive(buffer.getvalue(), "app/db.py") == ORIGINAL
    assert file_from_archive(buffer.getvalue(), "missing.py") is None


def test_related_paths_are_relative_imports_only():
    content = "from .helpers import x\nimport os\nfrom app.models import User\n"
    found = extract_related_paths("app/service.py", content)
    assert "app/helpers.py" in found
    assert all(not item.startswith("/") and ".." not in item for item in found)


def test_code_redaction_removes_credentials():
    content = 'TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz0123"\nSAFE = 1\n'
    redacted = redact_code(content)
    assert "ghp_abcdefghij" not in redacted
    assert "SAFE = 1" in redacted


# -------------------------------------------------------------- service


def test_approvable_requires_passed_validation_and_a_diff():
    service = AutofixService()
    proposal = {"status": "proposed", "diff": DIFF}
    assert service._approvable(proposal, [{"status": "passed"}]) is True
    assert service._approvable(proposal, [{"status": "failed"}]) is False
    assert service._approvable({"status": "proposed", "diff": None}, [{"status": "passed"}]) is False
    assert service._approvable({"status": "rejected", "diff": DIFF}, [{"status": "passed"}]) is False


def test_pull_request_body_states_verification_is_pending():
    service = AutofixService()
    body = service._pull_request_body(
        {
            "id": "p1",
            "generation": {"root_cause": "unsafe query", "why_it_fixes": "parameterized", "tests": []},
            "reasoning": {"sections": {"uncertainty": "unverified"}},
        },
        {
            "finding": {"id": "f1", "title": "SQL injection", "severity": "high", "confidence": "high", "file_path": "app/db.py"},
            "patches": [{"file_path": "app/db.py", "additions": 2, "deletions": 1}],
            "validations": [{"check_name": "context_match", "status": "passed", "detail": "ok"}],
        },
    )
    assert "VibeCheck AutoFix" in body
    assert "not merged automatically" in body
    assert "only marked verified" in body


# -------------------------------------------------------------- API routes


class FakeAutofix:
    def __init__(self) -> None:
        self.calls: list[tuple[str, object]] = []

    async def list_proposals(self, principal, workspace_id, **kwargs):
        self.calls.append(("list", workspace_id))
        return {"proposals": [], "counts": {}, "pull_requests": []}

    async def get(self, principal, proposal_id):
        self.calls.append(("get", proposal_id))
        return {"proposal": {"id": proposal_id}, "patches": [], "validations": [], "pull_request": None, "finding": None, "approvable": False}

    async def reason_finding(self, principal, finding_id, *, allow_model=True):
        self.calls.append(("reason", finding_id))
        return {"status": "deterministic", "ai_available": False}

    async def approve(self, principal, proposal_id, *, confirm):
        if confirm is not True:
            from fastapi import HTTPException

            raise HTTPException(400, "Explicit approval is required.")
        self.calls.append(("approve", proposal_id))
        return {"proposal": {"id": proposal_id, "status": "pr_created"}}

    async def reject(self, principal, proposal_id, reason=""):
        self.calls.append(("reject", proposal_id))
        return {"proposal": {"id": proposal_id, "status": "rejected"}}


@pytest.fixture
def client():
    fake = FakeAutofix()
    app.dependency_overrides[get_current_user] = lambda: USER
    app.dependency_overrides[get_autofix_service] = lambda: fake
    try:
        with TestClient(app) as test_client:
            yield test_client, fake
    finally:
        app.dependency_overrides.clear()


def test_autofix_routes_are_registered(client):
    test_client, fake = client
    listed = test_client.get("/v1/workspaces/ws-1/autofix")
    assert listed.status_code == 200
    assert fake.calls[-1] == ("list", "ws-1")

    fetched = test_client.get("/v1/autofix/proposals/p1")
    assert fetched.status_code == 200

    reasoned = test_client.post("/v1/findings/f1/reasoning", json={"allow_model": False})
    assert reasoned.status_code == 200


def test_approval_without_confirm_is_refused(client):
    test_client, _ = client
    response = test_client.post("/v1/autofix/proposals/p1/approve", json={})
    assert response.status_code == 400
    assert "Explicit approval" in response.json()["detail"]


def test_reject_route_passes_the_reason(client):
    test_client, fake = client
    response = test_client.post("/v1/autofix/proposals/p1/reject", json={"reason": "wrong fix"})
    assert response.status_code == 200
    assert fake.calls[-1] == ("reject", "p1")
