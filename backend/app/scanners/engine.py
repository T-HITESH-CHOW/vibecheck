"""Scan engine: runs the requested tools over an extracted source tree.

Native checks stay in this process; external scanners run through the adapter
contract in app.scanners.adapters, so adding one never changes this file's
control flow.
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from app.scanners import native
from app.scanners.adapters.base import ScanOptions
from app.scanners.health import adapter_for
from app.scanners.types import ScanCoverage, ScanOutput, ToolResult

EXTERNAL_KINDS = ("semgrep", "gitleaks", "osv")

# Limits on what one run may claim: a scanner that did not run is recorded as
# skipped and repeated in the limitations, never counted as a clean result.
TECHNOLOGY_MARKERS = {
    "package.json": "node",
    "next.config.ts": "nextjs",
    "next.config.js": "nextjs",
    "requirements.txt": "python",
    "pyproject.toml": "python",
    "manage.py": "django",
    "Dockerfile": "docker",
    "go.mod": "go",
    "Cargo.toml": "rust",
    "composer.json": "php",
    "Gemfile": "ruby",
    "pom.xml": "java",
}


def detect_technologies(root: Path) -> list[str]:
    found: list[str] = []
    for filename, label in TECHNOLOGY_MARKERS.items():
        if any(root.glob(f"**/{filename}")):
            if label not in found:
                found.append(label)
    return found


def run_source_scan(
    root: Path,
    kinds: list[str],
    options: ScanOptions | None = None,
    cancel: threading.Event | None = None,
) -> ScanOutput:
    output = ScanOutput(coverage=ScanCoverage())
    output.coverage.technologies = detect_technologies(root)
    options = options or ScanOptions()

    for kind in kinds:
        if cancel is not None and cancel.is_set():
            output.coverage.tools.append(
                ToolResult(tool=kind, status="cancelled", detail="Cancelled before this check started.")
            )
            continue

        if kind == "native_secrets":
            findings = native.scan_secrets(root)
            output.findings.extend(findings)
            output.coverage.tools.append(
                ToolResult(tool="native_secrets", version="builtin", status="ran", findings=len(findings))
            )
            continue

        if kind == "static_checks":
            findings = native.scan_static(root)
            output.findings.extend(findings)
            output.coverage.tools.append(
                ToolResult(tool="static_checks", version="builtin", status="ran", findings=len(findings))
            )
            continue

        adapter = adapter_for(kind)
        if adapter is not None:
            run = adapter.run(root, options=options, cancel=cancel)
            output.findings.extend(run.findings)
            output.coverage.tools.append(run.result)
            if run.raw is not None:
                output.raw_outputs[kind] = run.raw
            if kind == "semgrep" and run.result.status == "ran":
                output.coverage.limitations.append(
                    "Semgrep applies its own default ignore list, which excludes test "
                    "directories and vendored code; findings in those paths are not reported."
                )
            continue

        # Legacy adapters (gitleaks, osv) still run through the allowlisted
        # registry; they return the same ToolResult shape.
        from app.scanners import external

        runner = {
            "gitleaks": external.run_gitleaks,
            "osv": external.run_osv,
        }.get(kind)
        if runner is None:
            output.coverage.tools.append(
                ToolResult(
                    tool=kind,
                    status="skipped",
                    detail=f"No adapter or registry entry exists for {kind!r}.",
                )
            )
            continue
        output.coverage.tools.append(runner(root, output.findings))

    skipped = [
        t.tool
        for t in output.coverage.tools
        if t.status in {"skipped", "failed", "timeout", "cancelled"}
    ]
    if skipped:
        output.coverage.limitations.append(
            "These checks did not complete and their absence is not evidence of safety: "
            + ", ".join(sorted(skipped))
        )

    ran = [t.tool for t in output.coverage.tools if t.status == "ran"]
    if ran:
        output.coverage.limitations.append(
            "Checks that ran: " + ", ".join(sorted(ran)) + "."
        )

    output.coverage.limitations.append(
        "Static observations describe code patterns. Impact requires reachability review "
        "that this run does not perform."
    )

    return output


__all__ = ["run_source_scan", "detect_technologies", "EXTERNAL_KINDS"]
