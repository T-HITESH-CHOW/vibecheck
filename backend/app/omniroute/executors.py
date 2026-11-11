"""Executors for OmniRoute steps.

Every executor returns `(evidence, detail)` or `(None, reason)` when it cannot
run. Executors execute registered tools only; source tools are invoked through
the existing scanner engine, and the URL check reuses the guarded assessment.
"""

from __future__ import annotations

import asyncio
import fnmatch
from pathlib import Path
from typing import Any

from app.omniroute.adapters import detect
from app.omniroute.coordinator import Executor
from app.omniroute.planner import PlanStep


def _clean(path: str) -> str:
    return str(path).replace("\\", "/").lstrip("./")


def map_requirements(
    requirements: list[dict[str, Any]],
    files: list[str],
    changed_files: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Map requirements to files using declared globs — nothing inferred."""
    changed = [_clean(item) for item in (changed_files or [])]
    mappings: list[dict[str, Any]] = []

    for requirement in requirements:
        globs = [str(item) for item in (requirement.get("component_globs") or []) if str(item).strip()]
        matched: list[str] = []
        if globs:
            for path in files:
                candidate = _clean(path)
                if any(fnmatch.fnmatch(candidate, glob) or glob in candidate for glob in globs):
                    matched.append(path)
        changed_matches = [path for path in matched if _clean(path) in changed]
        mappings.append(
            {
                "requirement_key": requirement.get("key"),
                "category": requirement.get("category"),
                "globs": globs,
                "matched_files": matched[:25],
                "changed_files": changed_matches[:25],
                "mapped": bool(matched),
                "reason": (
                    "Declared component globs matched files in the project tree."
                    if matched
                    else "No declared component glob matched a file in the supplied tree."
                ),
            }
        )
    return mappings


async def framework_detection(step: PlanStep, context: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    files = [str(item) for item in (context.get("files") or [])]
    if not files and not context.get("source_root"):
        return None, "No file list was supplied, so the framework cannot be identified."
    if context.get("source_root"):
        from app.omniroute.adapters import detect_from_tree

        profiles = await asyncio.to_thread(detect_from_tree, context["source_root"])
    else:
        profiles = detect(files, context.get("manifests") or {})
    return (
        {
            "frameworks": [profile.as_dict() for profile in profiles],
            "detected": [profile.id for profile in profiles],
            "input": "source tree" if context.get("source_root") else "file list",
        },
        f"Detected {', '.join(profile.name for profile in profiles) or 'no framework'}.",
    )


async def contract_mapping(step: PlanStep, context: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    requirements = list(context.get("requirements") or [])
    if not requirements:
        return None, "No approved requirements were supplied."
    files = [str(item) for item in (context.get("files") or [])]
    mappings = map_requirements(requirements, files, context.get("changed_files"))
    mapped = sum(1 for item in mappings if item["mapped"])
    return (
        {"mappings": mappings, "mapped": mapped, "total": len(mappings)},
        f"{mapped}/{len(mappings)} requirements matched a declared component.",
    )


async def tenant_isolation_proof(
    step: PlanStep, context: dict[str, Any]
) -> tuple[dict[str, Any] | None, str]:
    from app.verification.tenant_isolation import run_fixture

    result = run_fixture()
    return result, f"{result['summary']['passed']}/{result['summary']['total']} scenarios behaved as specified."


async def source_scan(step: PlanStep, context: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    root = context.get("source_root")
    if not root or not Path(root).is_dir():
        return None, "No stored source snapshot is available for this plan."

    from app.scanners.engine import run_source_scan

    output = await asyncio.to_thread(run_source_scan, Path(root), [step.tool])
    findings = output.dedupe()
    coverage = output.coverage.as_dict()
    tool_run = next(
        (item for item in coverage.get("tool_runs", []) if item.get("tool") == step.tool),
        {},
    )
    return (
        {
            "tool": step.tool,
            "findings": len(findings),
            "findings_detail": [
                {
                    "title": finding.title,
                    "severity": finding.severity,
                    "file_path": finding.file_path,
                    "line_start": finding.line_start,
                    "rule_id": finding.rule_id,
                }
                for finding in findings[:50]
            ],
            "tool_run": tool_run,
            "coverage": coverage,
        },
        f"{step.tool} completed with {len(findings)} finding(s).",
    )


async def http_headers(step: PlanStep, context: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    target = context.get("target_url")
    if not target:
        return None, "No authorized target URL was supplied."

    from app.assessment import assess_url

    assessment = await asyncio.to_thread(assess_url, target)
    if assessment.error and not assessment.status_code:
        return (
            {
                "findings": [],
                "error": assessment.error,
                "limitations": assessment.limitations,
            },
            "The target produced no response; the check did not execute.",
        )
    return (
        {
            "status_code": assessment.status_code,
            "final_url": assessment.final_url,
            "findings_detail": [
                {
                    "title": finding.title,
                    "severity": finding.severity,
                    "rule_id": finding.rule_id,
                }
                for finding in assessment.findings
            ],
            "findings": len(assessment.findings),
            "limitations": assessment.limitations,
        },
        f"HTTP {assessment.status_code}; {len(assessment.findings)} observation(s).",
    )


async def evidence_analysis(step: PlanStep, context: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    from app.omniroute.evidence import analyse_evidence

    report = analyse_evidence(
        context.get("executions") or [],
        context.get("requirements") or [],
    )
    return report, report["summary"]


def build_executors(source_root: str | None = None) -> dict[str, Executor]:
    executors: dict[str, Executor] = {
        "framework_detection": framework_detection,
        "contract_mapping": contract_mapping,
        "tenant_isolation_proof": tenant_isolation_proof,
        "http_headers": http_headers,
        "evidence_analysis": evidence_analysis,
    }
    for tool in ("native_secrets", "static_checks", "semgrep", "gitleaks", "osv"):
        executors[tool] = source_scan
    return executors
