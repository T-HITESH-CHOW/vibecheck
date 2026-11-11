"""Tenant isolation proof.

Seven deterministic scenarios, executed against the synthetic fixture. Each
result records expected and actual behaviour, and the status compares them —
a result is never hardcoded. Anything that raises is recorded as an error and
counts as a failed scenario, not a pass.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from app.verification.fixture import FIXTURE_VERSION, SyntheticSaaS

SCENARIO_SPECS: list[dict[str, Any]] = [
    {
        "key": "isolation.a_reads_own_workspace",
        "title": "User A can read permitted Workspace A data",
        "expected": "allowed",
        "categories": ("tenant_isolation", "private_data_access"),
    },
    {
        "key": "isolation.b_reads_own_workspace",
        "title": "User B can read permitted Workspace B data",
        "expected": "allowed",
        "categories": ("tenant_isolation", "private_data_access"),
    },
    {
        "key": "isolation.a_denied_b_data",
        "title": "User A is denied Workspace B private data",
        "expected": "denied",
        "categories": ("tenant_isolation", "private_data_access"),
    },
    {
        "key": "isolation.b_denied_a_data",
        "title": "User B is denied Workspace A private data",
        "expected": "denied",
        "categories": ("tenant_isolation", "private_data_access"),
    },
    {
        "key": "isolation.member_denied_admin",
        "title": "A normal member is denied admin-only actions",
        "expected": "denied",
        "categories": ("role_permissions", "authorization"),
    },
    {
        "key": "isolation.anonymous_denied",
        "title": "An unauthenticated visitor is denied protected data",
        "expected": "denied",
        "categories": ("authentication", "authorization"),
    },
    {
        "key": "isolation.removed_member_denied",
        "title": "A removed member is denied workspace access",
        "expected": "denied",
        "categories": ("tenant_isolation", "authorization"),
    },
]


@dataclass
class ScenarioResult:
    scenario_key: str
    title: str
    expected: str
    actual: str
    status: str
    evidence: dict[str, Any]
    requirement_keys: list[str]
    error_detail: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "scenario_key": self.scenario_key,
            "title": self.title,
            "expected": self.expected,
            "actual": self.actual,
            "status": self.status,
            "requirement_keys": self.requirement_keys,
            "evidence": {
                "synthetic": True,
                "fixture_version": FIXTURE_VERSION,
                "detail": self.evidence,
            },
            "evidence_ref": f"fixture://{FIXTURE_VERSION}/{self.scenario_key}",
            "error_detail": self.error_detail,
        }


def _outcome(allowed: bool) -> str:
    return "allowed" if allowed else "denied"


def _runner(scenario_key: str) -> Callable[[SyntheticSaaS], dict[str, Any]]:
    if scenario_key == "isolation.a_reads_own_workspace":
        return lambda saas: saas.read_record(saas.login("user-a"), "rec-a-1").as_dict()
    if scenario_key == "isolation.b_reads_own_workspace":
        return lambda saas: saas.read_record(saas.login("user-b"), "rec-b-1").as_dict()
    if scenario_key == "isolation.a_denied_b_data":
        return lambda saas: saas.read_record(saas.login("user-a"), "rec-b-1").as_dict()
    if scenario_key == "isolation.b_denied_a_data":
        return lambda saas: saas.read_record(saas.login("user-b"), "rec-a-1").as_dict()
    if scenario_key == "isolation.member_denied_admin":
        return lambda saas: saas.admin_action(saas.login("member-a"), "ws-a").as_dict()
    if scenario_key == "isolation.anonymous_denied":
        return lambda saas: saas.read_record(saas.anonymous(), "rec-a-1").as_dict()

    def removed(saas: SyntheticSaaS) -> dict[str, Any]:
        saas.remove_member("ws-a", "removed-a")
        result = saas.read_record(saas.login("removed-a"), "rec-a-1")
        return {**result.as_dict(), "membership": saas.role_in(saas.login("removed-a"), "ws-a")}

    return removed


def _requirement_keys(categories: tuple[str, ...], mapping: dict[str, list[str]] | None) -> list[str]:
    if not mapping:
        return [categories[0]]
    keys: list[str] = []
    for category in categories:
        for key in mapping.get(category, []):
            if key not in keys:
                keys.append(key)
    return keys


def run_fixture(requirement_mapping: dict[str, list[str]] | None = None) -> dict[str, Any]:
    """Execute all seven scenarios against a fresh fixture instance each time."""
    results: list[ScenarioResult] = []

    for spec in SCENARIO_SPECS:
        saas = SyntheticSaaS()
        try:
            outcome = _runner(spec["key"])(saas)
            actual = _outcome(bool(outcome.get("allowed")))
            status = "passed" if actual == spec["expected"] else "failed"
            error = None
            detail = {
                "reason": outcome.get("reason"),
                "rows": outcome.get("rows", []),
                "expected": spec["expected"],
                "actual": actual,
            }
            if "membership" in outcome:
                detail["membership_after_removal"] = outcome["membership"]
        except Exception as exc:  # noqa: BLE001 - recorded as a failed scenario
            actual = "error"
            status = "failed"
            error = f"{type(exc).__name__}: {exc}"[:400]
            detail = {"expected": spec["expected"], "actual": "error"}

        results.append(
            ScenarioResult(
                scenario_key=spec["key"],
                title=spec["title"],
                expected=spec["expected"],
                actual=actual,
                status=status,
                evidence=detail,
                requirement_keys=_requirement_keys(spec["categories"], requirement_mapping),
                error_detail=error,
            )
        )

    passed = sum(1 for item in results if item.status == "passed")
    return {
        "kind": "tenant_isolation_proof",
        "fixture_version": FIXTURE_VERSION,
        "synthetic": True,
        "results": [item.as_dict() for item in results],
        "summary": {
            "total": len(results),
            "passed": passed,
            "failed": len(results) - passed,
            "headline": (
                "All synthetic isolation scenarios behaved as specified."
                if passed == len(results)
                else f"{len(results) - passed} scenario(s) did not behave as specified."
            ),
        },
        "limitations": [
            "This proof runs against a bundled synthetic fixture, not your application.",
            "It demonstrates the verification engine; it is not evidence about customer code.",
        ],
        "requirement_mapping": requirement_mapping or {},
    }
