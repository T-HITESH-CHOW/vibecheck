"""Compatibility-based router.

The router answers one question: given the detected framework, the requirement
categories and what is actually installed, which registered tools may run? It
never invents a tool, and every skip carries a reason.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

from app.omniroute.tools import TOOLS, ToolDefinition

#: Requirement category -> tools that can produce evidence for it.
CATEGORY_TOOLS: dict[str, tuple[str, ...]] = {
    "tenant_isolation": ("tenant_isolation_proof", "static_checks"),
    "authentication": ("static_checks", "native_secrets"),
    "authorization": ("static_checks",),
    "role_permissions": ("static_checks",),
    "private_data_access": ("static_checks", "native_secrets"),
    "session_security": ("static_checks", "http_headers"),
    "api_access_control": ("static_checks", "semgrep"),
    "input_validation": ("semgrep", "static_checks"),
    "security_configuration": ("http_headers", "static_checks"),
    "secrets": ("native_secrets", "gitleaks"),
    "dependencies": ("osv",),
}


@dataclass
class RoutingDecision:
    selected: list[str] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)
    reasons: dict[str, str] = field(default_factory=dict)
    unsupported_categories: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "selected": self.selected,
            "skipped": self.skipped,
            "reasons": self.reasons,
            "unsupported_categories": self.unsupported_categories,
        }


def _framework_compatible(tool: ToolDefinition, frameworks: Iterable[str]) -> bool:
    if "*" in tool.frameworks:
        return True
    declared = set(tool.frameworks)
    return bool(declared & set(frameworks))


def route(
    *,
    categories: Iterable[str],
    frameworks: Iterable[str],
    available: dict[str, bool] | None = None,
    permitted: set[str] | None = None,
    has_source: bool = True,
    has_target_url: bool = False,
) -> RoutingDecision:
    """Select tools for the given requirement categories."""
    decision = RoutingDecision()
    available = available if available is not None else {tid: t.available()[0] for tid, t in TOOLS.items()}
    permitted = permitted or set()
    frameworks = list(frameworks)

    wanted: list[str] = []
    for category in categories:
        tools = CATEGORY_TOOLS.get(category)
        if not tools:
            decision.unsupported_categories.append(category)
            continue
        for tool_id in tools:
            if tool_id not in wanted:
                wanted.append(tool_id)

    for tool_id in wanted:
        tool = TOOLS.get(tool_id)
        if not tool:
            decision.skipped.append({"tool": tool_id, "reason": "not registered"})
            continue
        if not _framework_compatible(tool, frameworks):
            decision.skipped.append({"tool": tool_id, "reason": "framework not supported"})
            continue
        if permitted and not set(tool.permissions) <= permitted:
            decision.skipped.append({"tool": tool_id, "reason": "permission not granted"})
            continue
        ok, reason = tool.available()
        if not ok:
            decision.skipped.append({"tool": tool_id, "reason": reason or "unavailable"})
            continue
        if tool.needs_source and not has_source:
            decision.skipped.append({"tool": tool_id, "reason": "no stored source snapshot"})
            continue
        if tool.id == "http_headers" and not has_target_url:
            decision.skipped.append({"tool": tool_id, "reason": "no authorized target URL"})
            continue
        decision.selected.append(tool_id)
        decision.reasons[tool_id] = tool.purpose

    return decision


def requirement_tool(category: str) -> tuple[str, ...]:
    return CATEGORY_TOOLS.get(category, ())
