"""Trivy, Checkov and Syft adapters.

All three are optional: if the binary is absent the adapter reports `skipped`
with a reason, the rest of the assessment still runs, and the coverage record
shows a partial result rather than a clean one.

Vendored toolchain (pinned, checksum-verified at install time):

* Trivy  0.76.2  Apache-2.0  — IaC misconfiguration + secret scanning, offline
* Checkov 3.4.5  Apache-2.0  — IaC policy checks (Dockerfile, Kubernetes, Terraform, ...)
* Syft   1.57.1  Apache-2.0  — SBOM / component inventory (no findings by design)

Trivy's vulnerability scanner is deliberately not enabled here: it needs a
downloaded vulnerability database, and a scan must not depend on a network
fetch at execution time. OSV-Scanner covers dependency vulnerabilities instead,
from the OSV API which is already part of the deployment's threat model.
"""

from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Iterable

from app.scanners.adapters.base import ScannerAdapter, ScannerRun, ScannerStatus, ScanOptions
from app.scanners.adapters.process import parse_json, run_process, version_line
from app.scanners.redact import redact, redact_text
from app.scanners.registry import resolve_binary
from app.scanners.types import Finding, ToolResult

PINNED_VERSIONS = {"trivy": "0.76.2", "checkov": "3.4.5", "syft": "1.57.1"}
MAX_FINDINGS = 2000

SEVERITY_MAP = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "UNKNOWN": "info",
    "INFO": "info",
}

_CWE = re.compile(r"CWE[-_ ]?(\d{1,4})", re.IGNORECASE)
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def _severity(value: Any) -> tuple[str, bool]:
    raw = str(value or "").upper()
    mapped = SEVERITY_MAP.get(raw)
    return (mapped, True) if mapped else ("medium", False)


def _refs(*values: Any) -> tuple[list[str], list[str]]:
    text = " ".join(str(item) for item in values if item)
    cwe = sorted({f"CWE-{match}" for match in _CWE.findall(text)})
    cve = sorted({match.upper() for match in _CVE.findall(text)})
    return cwe, cve


def _relative(path: str, root: Path) -> str:
    cleaned = str(path or "").replace("\\", "/")
    prefix = str(root).replace("\\", "/").rstrip("/")
    if prefix and cleaned.startswith(prefix):
        cleaned = cleaned[len(prefix) :]
    cleaned = cleaned.lstrip("/")
    while cleaned.startswith("../"):
        cleaned = cleaned[3:]
    return cleaned[:400]


class _ExternalAdapter(ScannerAdapter):
    binary_name: str = ""
    pinned: str = ""
    purpose: str = ""
    checks: list[dict[str, Any]] = []

    def binary(self) -> str | None:
        return resolve_binary(self.binary_name)

    def version(self) -> str:
        binary = self.binary()
        if not binary:
            return "not installed"
        raw = version_line([binary, "--version"], cwd=Path.cwd())
        # Both trivy and gitleaks print a prefix; the finding rows store the
        # bare version so comparisons are meaningful.
        match = re.search(r"\d+\.\d+\.\d+", raw)
        return match.group(0) if match else raw

    def probe(self, *, deep: bool = False) -> ScannerStatus:
        binary = self.binary()
        version = self.version() if binary else "not installed"
        return ScannerStatus(
            name=self.name,
            available=bool(binary),
            version=version,
            healthy=bool(binary),
            detail=(
                f"{self.purpose} Pinned version {self.pinned}."
                if binary
                else f"{self.binary_name} is not installed on this worker, so this engine cannot run."
            ),
            binary_path=binary,
            checks=list(self.checks),
            config={"pinned_version": self.pinned, "offline": True, "deep_probe": deep},
        )

    def _skipped(self, detail: str) -> ScannerRun:
        return ScannerRun(
            result=ToolResult(tool=self.name, version="unavailable", status="skipped", detail=detail)
        )


class TrivyAdapter(_ExternalAdapter):
    name = "trivy"
    binary_name = "trivy"
    pinned = PINNED_VERSIONS["trivy"]
    purpose = "IaC misconfiguration and secret scanning."
    checks = [
        {"id": "misconfig", "label": "Dockerfile, Kubernetes, Terraform and cloud IaC policies"},
        {"id": "secret", "label": "Secret patterns in the extracted source tree"},
    ]

    def run(self, root: Path, *, options: ScanOptions | None = None, cancel: Any = None) -> ScannerRun:
        binary = self.binary()
        if not binary:
            return self._skipped("trivy is not installed on this worker.")
        options = options or ScanOptions()
        budget = options.budget(240)
        # The cache lives outside the scanned tree so a scan never writes into
        # customer source, and it is removed afterwards.
        cache = tempfile.mkdtemp(prefix="vc-trivy-cache-")
        argv = [
            binary,
            "fs",
            "--scanners",
            "misconfig,secret",
            "--format",
            "json",
            "--quiet",
            "--skip-db-update",
            "--skip-java-db-update",
            "--timeout",
            f"{max(30, budget)}s",
            "--cache-dir",
            cache,
            str(root),
        ]
        try:
            run = run_process(argv, cwd=root, timeout=budget + 30, cancel=cancel)
        finally:
            shutil.rmtree(cache, ignore_errors=True)
        result = ToolResult(tool=self.name, version=self.version(), duration_ms=run.duration_ms)
        if run.failure == "cancelled":
            result.status = "cancelled"
            result.detail = "Cancelled before Trivy started."
            return ScannerRun(result=result)
        if run.failure == "timeout":
            result.status = "timeout"
            result.detail = "Trivy exceeded its time budget."
            return ScannerRun(result=result)
        if not run.ok:
            result.status = "failed"
            result.detail = f"Trivy could not run: {run.failure}"
            return ScannerRun(result=result)

        result.exit_code = run.exit_code
        try:
            payload = parse_json(run.stdout)
        except json.JSONDecodeError:
            result.status = "failed"
            result.detail = "Trivy did not return parseable JSON."
            return ScannerRun(result=result)

        findings, warnings = parse_trivy(payload, root, version=result.version)
        result.status = "ran"
        result.findings = len(findings)
        result.detail = " | ".join(warnings) if warnings else "Trivy completed."
        return ScannerRun(result=result, findings=findings, raw=payload)


class CheckovAdapter(_ExternalAdapter):
    name = "checkov"
    binary_name = "checkov"
    pinned = PINNED_VERSIONS["checkov"]
    purpose = "Infrastructure-as-code policy checks."
    checks = [
        {"id": "dockerfile", "label": "Dockerfile policies"},
        {"id": "kubernetes", "label": "Kubernetes manifests"},
        {"id": "terraform", "label": "Terraform modules"},
        {"id": "cloudformation", "label": "CloudFormation templates"},
        {"id": "helm", "label": "Helm charts"},
        {"id": "github_actions", "label": "GitHub Actions workflows"},
    ]

    def _launcher(self) -> list[str] | None:
        """A real executable, or the module entry point.

        Windows pip installs place `checkov.CMD` on PATH, which cannot be spawned
        without a shell; this adapter never uses a shell, so it prefers the
        module (`python -m checkov.main`) in that case.
        """
        resolved = resolve_binary(self.binary_name)
        if resolved and not resolved.lower().endswith((".cmd", ".bat")):
            return [resolved]
        try:
            import checkov  # noqa: F401
        except ImportError:
            return None
        return [sys.executable, "-m", "checkov.main"]

    def binary(self) -> str | None:
        launcher = self._launcher()
        return launcher[0] if launcher else None

    def version(self) -> str:
        launcher = self._launcher()
        if not launcher:
            return "not installed"
        return version_line(launcher + ["--version"], cwd=Path.cwd())

    def run(self, root: Path, *, options: ScanOptions | None = None, cancel: Any = None) -> ScannerRun:
        launcher = self._launcher()
        if not launcher:
            return self._skipped("checkov is not installed on this worker.")
        argv = launcher + ["-d", str(root)]
        options = options or ScanOptions()
        budget = options.budget(240)
        argv += [
            "--output",
            "json",
            "--compact",
            "--quiet",
            "--framework",
            "dockerfile,kubernetes,terraform,cloudformation,helm,github_actions",
        ]
        run = run_process(argv, cwd=root, timeout=budget + 30, cancel=cancel)
        result = ToolResult(tool=self.name, version=self.version(), duration_ms=run.duration_ms)
        if run.failure == "cancelled":
            result.status = "cancelled"
            result.detail = "Cancelled before Checkov started."
            return ScannerRun(result=result)
        if run.failure == "timeout":
            result.status = "timeout"
            result.detail = "Checkov exceeded its time budget."
            return ScannerRun(result=result)
        if not run.ok:
            result.status = "failed"
            result.detail = f"Checkov could not run: {run.failure}"
            return ScannerRun(result=result)

        result.exit_code = run.exit_code
        try:
            payload = parse_json(run.stdout)
        except json.JSONDecodeError:
            # Checkov exits 2 when it could not parse any file; that is reported,
            # not treated as a clean result.
            result.status = "failed"
            result.detail = (run.stderr or "Checkov did not return parseable JSON.")[-300:]
            return ScannerRun(result=result)

        findings, warnings = parse_checkov(payload, root)
        result.status = "ran"
        result.findings = len(findings)
        result.detail = " | ".join(warnings) if warnings else "Checkov completed."
        return ScannerRun(result=result, findings=findings, raw=payload)


class SyftAdapter(_ExternalAdapter):
    name = "syft"
    binary_name = "syft"
    pinned = PINNED_VERSIONS["syft"]
    purpose = "Software bill of materials and component inventory."
    checks = [{"id": "sbom", "label": "Dependency inventory for Python, npm, Go, Java and OS packages"}]

    def version(self) -> str:
        binary = self.binary()
        if not binary:
            return "not installed"
        raw = version_line([binary, "version"], cwd=Path.cwd())
        match = re.search(r"\d+\.\d+\.\d+", raw)
        return match.group(0) if match else raw

    def run(self, root: Path, *, options: ScanOptions | None = None, cancel: Any = None) -> ScannerRun:
        binary = self.binary()
        if not binary:
            return self._skipped("syft is not installed on this worker.")
        options = options or ScanOptions()
        budget = options.budget(180)
        argv = [binary, f"dir:{root}", "-o", "json", "--quiet"]
        run = run_process(argv, cwd=root, timeout=budget + 30, cancel=cancel)
        result = ToolResult(tool=self.name, version=self.version(), duration_ms=run.duration_ms)
        if run.failure == "cancelled":
            result.status = "cancelled"
            result.detail = "Cancelled before Syft started."
            return ScannerRun(result=result)
        if run.failure == "timeout":
            result.status = "timeout"
            result.detail = "Syft exceeded its time budget."
            return ScannerRun(result=result)
        if not run.ok:
            result.status = "failed"
            result.detail = f"Syft could not run: {run.failure}"
            return ScannerRun(result=result)

        result.exit_code = run.exit_code
        try:
            payload = parse_json(run.stdout)
        except json.JSONDecodeError:
            result.status = "failed"
            result.detail = "Syft did not return parseable JSON."
            return ScannerRun(result=result)

        artifacts = payload.get("artifacts") if isinstance(payload, dict) else None
        count = len(artifacts or [])
        result.status = "ran"
        result.findings = 0
        result.detail = (
            f"{count} component(s) inventoried. An SBOM records what is installed; it does not "
            "assert that any component is vulnerable."
        )
        return ScannerRun(result=result, findings=[], raw=payload)


# ------------------------------------------------------------------ parsing


def parse_trivy(payload: Any, root: Path, *, version: str = "") -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    warnings: list[str] = []
    if not isinstance(payload, dict):
        return findings, ["Trivy output was not an object."]

    for block in payload.get("Results") or []:
        if not isinstance(block, dict):
            continue
        target = _relative(str(block.get("Target") or ""), root)
        for item in block.get("Misconfigurations") or []:
            if len(findings) >= MAX_FINDINGS:
                break
            severity, known = _severity(item.get("Severity"))
            cause = item.get("CauseMetadata") or {}
            cwe, cve = _refs(item.get("References"), item.get("PrimaryURL"), item.get("Title"))
            raw_lines = cause.get("Code", {}).get("Lines") if isinstance(cause.get("Code"), dict) else None
            lines = [
                str(entry.get("Content")) if isinstance(entry, dict) else str(entry)
                for entry in (raw_lines or [])
            ]
            description = str(item.get("Message") or item.get("Description") or "")[:1500]
            findings.append(
                Finding(
                    scanner="trivy",
                    rule_id=str(item.get("ID") or "trivy.misconfig"),
                    title=str(item.get("Title") or "Infrastructure misconfiguration")[:200],
                    severity=severity,
                    category="configuration",
                    confidence="high" if item.get("Status") in (None, "FAIL") else "medium",
                    description=description,
                    file_path=target,
                    line_start=int(cause.get("StartLine") or 0),
                    line_end=int(cause.get("EndLine") or 0),
                    affected_component=str(item.get("AVDID") or block.get("Type") or "")[:200],
                    remediation=str(item.get("Resolution") or "")[:2000],
                    evidence=redact_text("\n".join(lines)) if lines else description[:700],
                    metadata={
                        "scanner_version": version,
                        "engine": "trivy",
                        "rule": item.get("ID"),
                        "cwe": cwe,
                        "cve": cve,
                        "severity_source": "scanner" if known else "default",
                        "primary_url": item.get("PrimaryURL"),
                        "target": target,
                    },
                ).normalize()
            )
        for item in block.get("Secrets") or []:
            if len(findings) >= MAX_FINDINGS:
                break
            severity, known = _severity(item.get("Severity"))
            match = str(item.get("Match") or "")
            findings.append(
                Finding(
                    scanner="trivy",
                    rule_id=str(item.get("RuleID") or "trivy.secret"),
                    title=str(item.get("Title") or "Potential secret in source")[:200],
                    severity=severity if known else "high",
                    category="secrets",
                    confidence="high",
                    description="A credential-like pattern was found in the source tree. The value is redacted.",
                    file_path=target,
                    line_start=int(item.get("StartLine") or 0),
                    line_end=int(item.get("EndLine") or 0),
                    affected_component="secret",
                    remediation="Rotate the credential, remove it from history, and load it from a secret store.",
                    evidence=redact(match)[:700] if match else "",
                    metadata={
                        "scanner_version": version,
                        "engine": "trivy",
                        "rule": item.get("RuleID"),
                        "severity_source": "scanner" if known else "default",
                        "target": target,
                    },
                ).normalize()
            )

    if not findings:
        warnings.append("Trivy produced no misconfigurations or secrets for this tree.")
    return findings, warnings


def parse_checkov(payload: Any, root: Path) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    warnings: list[str] = []
    reports: Iterable[Any] = payload if isinstance(payload, list) else [payload]
    for report in reports:
        if not isinstance(report, dict):
            continue
        check_type = str(report.get("check_type") or "iac")
        failed = ((report.get("results") or {}).get("failed_checks")) or []
        for item in failed:
            if len(findings) >= MAX_FINDINGS:
                break
            if not isinstance(item, dict):
                continue
            severity, known = _severity(item.get("severity"))
            line_range = item.get("file_line_range") or [0, 0]
            start = int(line_range[0]) if line_range else 0
            end = int(line_range[1]) if len(line_range) > 1 else start
            cwe, cve = _refs(item.get("guideline"), item.get("description"), item.get("check_name"))
            findings.append(
                Finding(
                    scanner="checkov",
                    rule_id=str(item.get("check_id") or "checkov.policy"),
                    title=str(item.get("check_name") or "IaC policy failure")[:200],
                    severity=severity,
                    category="configuration",
                    confidence="high",
                    description=str(
                        item.get("description") or item.get("short_description") or ""
                    )[:1500],
                    file_path=_relative(str(item.get("file_path") or ""), root),
                    line_start=start,
                    line_end=end,
                    affected_component=str(item.get("resource") or check_type)[:200],
                    remediation=str(item.get("guideline") or "")
                    or "Apply the policy guidance for this resource.",
                    evidence=redact_text(str(item.get("code_block") or ""))[:700],
                    metadata={
                        "scanner_version": PINNED_VERSIONS["checkov"],
                        "engine": "checkov",
                        "check_type": check_type,
                        "bc_check_id": item.get("bc_check_id"),
                        "cwe": cwe,
                        "cve": cve,
                        "severity_source": "scanner" if known else "default",
                    },
                ).normalize()
            )
    if not findings:
        warnings.append("Checkov produced no policy failures for this tree.")
    return findings, warnings


__all__ = [
    "CheckovAdapter",
    "PINNED_VERSIONS",
    "SyftAdapter",
    "TrivyAdapter",
    "parse_checkov",
    "parse_trivy",
]
