"""Living Security Contracts.

A contract is a versioned set of requirements. Drafts may be edited; an
approved version is immutable by construction (the service refuses updates and
the database trigger blocks them). Verification always references an exact
contract version.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable

CATEGORIES: dict[str, str] = {
    "tenant_isolation": "Tenant isolation",
    "authentication": "Authentication",
    "authorization": "Authorization",
    "role_permissions": "Role permissions",
    "private_data_access": "Private data access",
    "session_security": "Session security",
    "api_access_control": "API access control",
    "input_validation": "Input validation",
    "security_configuration": "Security configuration",
    "secrets": "Secret handling",
    "dependencies": "Dependency hygiene",
}

SEVERITIES = ("critical", "high", "medium", "low")
STATUSES = ("draft", "approved", "archived")
KEY_PATTERN = re.compile(r"^[a-z][a-z0-9_.-]{2,59}$")


@dataclass
class ContractProblem:
    index: int
    field: str
    message: str

    def as_dict(self) -> dict[str, Any]:
        return {"index": self.index, "field": self.field, "message": self.message}


def normalize_requirement(item: dict[str, Any], index: int) -> dict[str, Any]:
    key = str(item.get("key") or "").strip().lower()
    category = str(item.get("category") or "").strip().lower()
    globs = item.get("component_globs") or []
    if isinstance(globs, str):
        globs = [part.strip() for part in globs.split(",") if part.strip()]
    return {
        "key": key,
        "category": category,
        "title": str(item.get("title") or "").strip()[:160],
        "statement": str(item.get("statement") or "").strip()[:2000],
        "severity": str(item.get("severity") or "high").strip().lower(),
        "component_globs": [str(glob)[:200] for glob in globs][:20],
        "scenario": str(item.get("scenario") or "").strip()[:80],
        "sort_order": int(item.get("sort_order") or index),
    }


def validate_requirements(items: Iterable[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (normalized requirements, problems). Never repairs silently."""
    normalized: list[dict[str, Any]] = []
    problems: list[dict[str, Any]] = []
    seen: set[str] = set()

    for index, item in enumerate(items):
        if not isinstance(item, dict):
            problems.append(ContractProblem(index, "requirement", "Must be an object.").as_dict())
            continue
        requirement = normalize_requirement(item, index)
        if not KEY_PATTERN.match(requirement["key"]):
            problems.append(
                ContractProblem(index, "key", "Use 3–60 lowercase letters, digits, dot, dash or underscore.").as_dict()
            )
        elif requirement["key"] in seen:
            problems.append(ContractProblem(index, "key", "Duplicate requirement key.").as_dict())
        if requirement["category"] not in CATEGORIES:
            problems.append(
                ContractProblem(
                    index,
                    "category",
                    "Unknown category. Choose one of: " + ", ".join(sorted(CATEGORIES)),
                ).as_dict()
            )
        if not requirement["title"]:
            problems.append(ContractProblem(index, "title", "A requirement needs a title.").as_dict())
        if not requirement["statement"]:
            problems.append(ContractProblem(index, "statement", "State what must be true.").as_dict())
        if requirement["severity"] not in SEVERITIES:
            problems.append(
                ContractProblem(index, "severity", "Use critical, high, medium or low.").as_dict()
            )
        seen.add(requirement["key"])
        normalized.append(requirement)

    if not normalized and not problems:
        problems.append(ContractProblem(0, "requirements", "A contract needs at least one requirement.").as_dict())

    return normalized, problems


def next_version(versions: Iterable[int]) -> int:
    existing = [int(item) for item in versions if item]
    return (max(existing) if existing else 0) + 1


def can_edit(status: str) -> bool:
    return status == "draft"


def can_approve(status: str) -> bool:
    return status == "draft"


def summarize(requirements: list[dict[str, Any]], decisions: list[dict[str, Any]]) -> dict[str, Any]:
    by_category: dict[str, int] = {}
    for requirement in requirements:
        category = str(requirement.get("category"))
        by_category[category] = by_category.get(category, 0) + 1
    states: dict[str, int] = {}
    for decision in decisions:
        state = str(decision.get("state"))
        states[state] = states.get(state, 0) + 1
    return {"total": len(requirements), "by_category": by_category, "states": states}


def coverage_gaps(requirements: list[dict[str, Any]]) -> list[str]:
    """Categories present in the contract that no registered tool can verify."""
    from app.omniroute.router import CATEGORY_TOOLS

    return sorted({str(item.get("category")) for item in requirements if str(item.get("category")) not in CATEGORY_TOOLS})
