"""Living Security Contract validation and lifecycle rules."""

from __future__ import annotations

from app.contracts import (
    CATEGORIES,
    can_approve,
    can_edit,
    coverage_gaps,
    next_version,
    summarize,
    validate_requirements,
)

GOOD = {
    "key": "tenant.records.isolated",
    "category": "tenant_isolation",
    "title": "Records are isolated per tenant",
    "statement": "A member of one workspace cannot read another workspace's records.",
    "severity": "critical",
    "component_globs": ["app/api/records/*.ts"],
}


def test_valid_requirement_normalizes() -> None:
    normalized, problems = validate_requirements([GOOD])
    assert problems == []
    assert normalized[0]["key"] == "tenant.records.isolated"
    assert normalized[0]["component_globs"] == ["app/api/records/*.ts"]


def test_invalid_category_and_key_are_reported() -> None:
    _, problems = validate_requirements([{**GOOD, "category": "nonsense"}, {**GOOD, "key": "X"}])
    fields = {problem["field"] for problem in problems}
    assert "category" in fields
    assert "key" in fields


def test_duplicate_and_empty_contracts_are_refused() -> None:
    _, problems = validate_requirements([GOOD, GOOD])
    assert any("Duplicate" in problem["message"] for problem in problems)

    _, empty = validate_requirements([])
    assert empty and empty[0]["field"] == "requirements"


def test_versions_are_monotonic_and_draft_only_editable() -> None:
    assert next_version([]) == 1
    assert next_version([1, 2]) == 3
    assert can_edit("draft") is True
    assert can_edit("approved") is False
    assert can_approve("draft") is True
    assert can_approve("approved") is False


def test_categories_cover_the_required_set() -> None:
    assert {
        "tenant_isolation",
        "authentication",
        "authorization",
        "role_permissions",
        "private_data_access",
        "session_security",
        "api_access_control",
        "input_validation",
        "security_configuration",
    } <= set(CATEGORIES)


def test_summary_and_coverage_gaps() -> None:
    normalized, _ = validate_requirements([GOOD])
    summary = summarize(normalized, [{"state": "passed"}])
    assert summary["total"] == 1
    assert summary["states"]["passed"] == 1

    gaps = coverage_gaps([{**GOOD, "category": "business_logic"}])
    assert "business_logic" in gaps
