"""Verification decision states.

A requirement may only be reported as `passed` when an executed check produced
explicit passing evidence. Missing execution, absent evidence, disagreement
between tools and unimplemented checks all resolve to states that say so.
"""

from __future__ import annotations

from typing import Any, Iterable

DECISION_STATES = (
    "passed",
    "failed",
    "unverified",
    "needs_manual_review",
    "unsupported",
)

PASSING_STATUSES = {"passed", "pass", "ran", "completed"}
FAILING_STATUSES = {"failed", "fail", "error", "timeout"}


def decide_requirement(
    *,
    requirement_key: str,
    results: Iterable[dict[str, Any]],
    has_tool: bool = True,
    supported: bool = True,
) -> dict[str, Any]:
    """Resolve one requirement from persisted verification results."""
    rows = [row for row in results if row.get("requirement_key") == requirement_key]

    if not supported or not has_tool:
        return {
            "requirement_key": requirement_key,
            "state": "unsupported",
            "reason": "No registered tool can verify this requirement.",
            "evidence": [],
        }

    if not rows:
        return {
            "requirement_key": requirement_key,
            "state": "unverified",
            "reason": "No check has been executed for this requirement.",
            "evidence": [],
        }

    passed = [row for row in rows if str(row.get("status")).lower() in PASSING_STATUSES]
    failed = [row for row in rows if str(row.get("status")).lower() in FAILING_STATUSES]
    inconclusive = [
        row
        for row in rows
        if str(row.get("status")).lower() not in PASSING_STATUSES | FAILING_STATUSES
    ]

    # Explicit contradiction: at least one tool says the control holds and one
    # says it does not. That is never resolved automatically.
    if passed and failed:
        return {
            "requirement_key": requirement_key,
            "state": "needs_manual_review",
            "reason": "Executed checks disagree about this requirement.",
            "evidence": rows,
        }

    if failed:
        return {
            "requirement_key": requirement_key,
            "state": "failed",
            "reason": "An executed check produced failing evidence.",
            "evidence": rows,
        }

    if passed:
        missing = [row for row in passed if not row.get("evidence")]
        if missing:
            return {
                "requirement_key": requirement_key,
                "state": "needs_manual_review",
                "reason": "A passing result was stored without evidence.",
                "evidence": rows,
            }
        return {
            "requirement_key": requirement_key,
            "state": "passed",
            "reason": "An executed check produced passing evidence.",
            "evidence": rows,
        }

    if inconclusive:
        return {
            "requirement_key": requirement_key,
            "state": "unverified",
            "reason": "A check ran but did not produce a conclusive result.",
            "evidence": rows,
        }

    return {
        "requirement_key": requirement_key,
        "state": "unverified",
        "reason": "No usable result was stored.",
        "evidence": rows,
    }


def overall_decision(requirement_decisions: Iterable[dict[str, Any]]) -> dict[str, Any]:
    states = [item.get("state") for item in requirement_decisions]
    if not states:
        return {
            "state": "unverified",
            "reason": "No requirement was evaluated.",
            "counts": {state: 0 for state in DECISION_STATES},
        }

    counts = {state: states.count(state) for state in DECISION_STATES}
    if counts["failed"]:
        state = "failed"
    elif counts["needs_manual_review"]:
        state = "needs_manual_review"
    elif counts["unsupported"] == len(states):
        state = "unsupported"
    elif counts["passed"] == len(states):
        state = "passed"
    else:
        state = "unverified"

    return {
        "state": state,
        "reason": f"{counts['passed']} passed, {counts['failed']} failed, "
        f"{counts['unverified']} unverified, {counts['needs_manual_review']} need review, "
        f"{counts['unsupported']} unsupported.",
        "counts": counts,
    }
