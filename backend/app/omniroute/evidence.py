"""Evidence analyst.

The analyst only restates execution records. It cannot create a finding, a
severity or a pass. Its useful output is the honest shape of the evidence:
what confirmed something, what is merely potential, where two tools disagree,
what did not run, and which additional permitted checks exist.
"""

from __future__ import annotations

from typing import Any

from app.omniroute.decision import decide_requirement
from app.omniroute.router import CATEGORY_TOOLS
from app.omniroute.tools import TOOLS


def _requirement_results(executions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for execution in executions:
        if execution.get("status") != "completed":
            continue
        evidence = execution.get("evidence") or {}
        if not isinstance(evidence, dict):
            continue
        for item in evidence.get("results") or []:
            if not isinstance(item, dict):
                continue
            status = str(item.get("status") or "").lower()
            for key in item.get("requirement_keys") or []:
                rows.append(
                    {
                        "requirement_key": key,
                        "status": status,
                        "tool": execution.get("tool"),
                        "scenario_key": item.get("scenario_key"),
                        "expected": item.get("expected"),
                        "actual": item.get("actual"),
                        "evidence": {
                            "scenario_key": item.get("scenario_key"),
                            "expected": item.get("expected"),
                            "actual": item.get("actual"),
                            "detail": item.get("evidence"),
                            "evidence_ref": item.get("evidence_ref"),
                        },
                        "error_detail": item.get("error_detail"),
                    }
                )
        for mapping in evidence.get("mappings") or []:
            if isinstance(mapping, dict) and str(mapping.get("category")) == "tenant_isolation":
                continue
    return rows


def analyse_evidence(
    executions: list[dict[str, Any]],
    requirements: list[dict[str, Any]],
) -> dict[str, Any]:
    requirement_rows = _requirement_results(executions)

    confirmed: list[dict[str, Any]] = []
    potential: list[dict[str, Any]] = []
    missing: list[dict[str, Any]] = []

    for execution in executions:
        status = execution.get("status")
        tool = execution.get("tool")
        if status in ("failed", "timeout"):
            potential.append(
                {
                    "tool": tool,
                    "kind": "tool_failure",
                    "detail": execution.get("error") or "The tool did not complete.",
                }
            )
            continue
        if status == "skipped":
            missing.append({"tool": tool, "detail": execution.get("detail") or "Not executed."})
            continue
        evidence = execution.get("evidence") or {}
        if not isinstance(evidence, dict):
            continue

        if evidence.get("findings_detail"):
            for finding in evidence["findings_detail"][:50]:
                confirmed.append(
                    {
                        "tool": tool,
                        "kind": "observation",
                        "title": finding.get("title"),
                        "severity": finding.get("severity"),
                        "file_path": finding.get("file_path"),
                        "line_start": finding.get("line_start"),
                    }
                )
        if evidence.get("frameworks") is not None:
            for profile in evidence.get("frameworks") or []:
                if profile.get("confidence") in ("low", "medium"):
                    potential.append(
                        {
                            "tool": tool,
                            "kind": "weak_detection",
                            "detail": f"{profile.get('name')} detected with {profile.get('confidence')} confidence.",
                        }
                    )

    decisions = []
    for requirement in requirements:
        key = str(requirement.get("key") or "")
        category = str(requirement.get("category") or "")
        supported = bool(CATEGORY_TOOLS.get(category))
        decisions.append(
            decide_requirement(
                requirement_key=key,
                results=requirement_rows,
                has_tool=supported,
                supported=supported,
            )
        )

    contradictions: list[dict[str, Any]] = []
    for decision in decisions:
        if decision["state"] == "needs_manual_review":
            contradictions.append(
                {
                    "requirement_key": decision["requirement_key"],
                    "reason": decision["reason"],
                    "evidence": decision["evidence"],
                }
            )

    citations = {row["requirement_key"] for row in requirement_rows}
    uncovered = [
        str(requirement.get("key"))
        for requirement in requirements
        if str(requirement.get("key")) not in citations
    ]

    executed_tools = {execution.get("tool") for execution in executions if execution.get("status") == "completed"}
    suggested = [
        {
            "tool": tool,
            "reason": TOOLS[tool].purpose,
            "available": TOOLS[tool].available()[0],
        }
        for tool in TOOLS
        if tool not in executed_tools and TOOLS[tool].available()[0]
    ][:6]

    return {
        "requirement_results": requirement_rows,
        "decisions": decisions,
        "confirmed": confirmed,
        "potential": potential,
        "contradictions": contradictions,
        "missing_evidence": missing,
        "uncovered_requirements": uncovered,
        "suggested_checks": suggested,
        "summary": (
            f"{len(confirmed)} confirmed observation(s), {len(potential)} potential risk(s), "
            f"{len(missing)} skipped check(s), {len(uncovered)} requirement(s) without evidence."
        ),
        "honesty": (
            "Confirmed means a registered tool executed and recorded the result. "
            "It does not prove exploitability, and a skipped check is not a pass."
        ),
    }
