"""Tenant isolation proof: results must come from executing the fixture."""

from __future__ import annotations

from app.verification.fixture import SyntheticSaaS
from app.verification.tenant_isolation import SCENARIO_SPECS, run_fixture


def test_fixture_enforces_rules_directly() -> None:
    saas = SyntheticSaaS()
    allowed = saas.read_record(saas.login("user-a"), "rec-a-1")
    denied = saas.read_record(saas.login("user-a"), "rec-b-1")
    assert allowed.allowed is True
    assert denied.allowed is False
    assert saas.admin_action(saas.login("member-a"), "ws-a").allowed is False
    assert saas.read_record(saas.anonymous(), "rec-a-1").allowed is False


def test_all_seven_scenarios_pass_on_the_fixture() -> None:
    result = run_fixture()
    assert result["fixture_version"] == "tenant-fixture-v1"
    assert result["synthetic"] is True
    assert result["summary"]["total"] == 7
    assert result["summary"]["passed"] == 7
    assert all(item["status"] == "passed" for item in result["results"])
    assert all(item["evidence"]["detail"] for item in result["results"])


def test_results_are_computed_not_hardcoded(monkeypatch) -> None:
    """Break the fixture's authorization rule and the proof must fail."""

    from app.verification.fixture import AccessResult

    monkeypatch.setattr(
        SyntheticSaaS,
        "read_record",
        lambda self, session, record_id: AccessResult(True, "tampered", [record_id]),
    )
    result = run_fixture()
    failed = [item for item in result["results"] if item["status"] == "failed"]
    assert len(failed) >= 4
    assert result["summary"]["passed"] < 7


def test_requirement_mapping_labels_results() -> None:
    mapping = {
        "tenant_isolation": ["tenant.records.isolated"],
        "role_permissions": ["roles.admin.only"],
    }
    result = run_fixture(mapping)
    keys = {key for item in result["results"] for key in item["requirement_keys"]}
    assert "tenant.records.isolated" in keys
    assert "roles.admin.only" in keys
    assert len(SCENARIO_SPECS) == 7
