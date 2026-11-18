"""Deep-engine adapters: parsing, failure isolation and real execution.

Parser tests use captured output from the pinned binaries (fixtures are real
scanner JSON, trimmed). Execution tests run the vendored binaries against the
harmless fixture project and are skipped when a binary is absent, so the suite
still passes on a worker without the deep toolchain.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from app.scanners.adapters import external_tools
from app.scanners.adapters.base import ScanOptions
from app.scanners.adapters.external_tools import (
    CheckovAdapter,
    SyftAdapter,
    TrivyAdapter,
    parse_checkov,
    parse_trivy,
)
from app.scanners.adapters.process import RunResult
from app.scanners.engine import run_source_scan
from app.scanners.health import ADAPTERS, clear_cache, scanner_status
from app.scanners.registry import TOOLS
from app.scanners.types import Finding

FIXTURE = Path(__file__).parent / "fixtures" / "deepstack"


def _load(name: str):
    return json.loads((FIXTURE / name).read_text(encoding="utf-8"))


def _available(adapter) -> bool:
    return adapter.binary() is not None


# ------------------------------------------------------------------ registry


def test_new_engines_are_in_the_registry_and_adapter_map():
    for name in ("trivy", "checkov", "syft"):
        assert name in TOOLS
        assert name in ADAPTERS
        assert ADAPTERS[name].name == name


def test_health_reports_a_pinned_version_when_installed():
    clear_cache()
    status = scanner_status("trivy", refresh=True)
    assert status["name"] == "trivy"
    assert status["config"]["pinned_version"] == "0.76.2"
    if status["available"]:
        assert status["version"].startswith("0.76")


# ------------------------------------------------------------------- parsing


def test_trivy_parser_normalises_misconfigurations():
    findings, _ = parse_trivy(_load("trivy-output.json"), FIXTURE, version="0.76.2")
    assert findings, "captured Trivy output must produce findings"
    top = findings[0]
    assert top.scanner == "trivy"
    assert top.rule_id.startswith(("DS-", "KSV-", "AVD"))
    assert top.file_path in {"Dockerfile", "k8s/deployment.yaml"}
    assert not top.file_path.startswith("/")
    assert top.line_start > 0
    assert top.severity in {"critical", "high", "medium", "low", "info"}
    assert top.metadata["engine"] == "trivy"
    assert top.metadata["scanner_version"] == "0.76.2"
    assert isinstance(top.metadata["cwe"], list)


def test_trivy_parser_redacts_a_detected_secret():
    payload = {
        "Results": [
            {
                "Target": "app/config.py",
                "Secrets": [
                    {
                        "RuleID": "aws-access-key-id",
                        "Title": "AWS Access Key ID",
                        "Severity": "CRITICAL",
                        "StartLine": 4,
                        "EndLine": 4,
                        "Match": "AKIA" + "Z" * 16,
                    }
                ],
            }
        ]
    }
    findings, _ = parse_trivy(payload, FIXTURE, version="0.76.2")
    assert findings[0].severity == "critical"
    assert findings[0].category == "secrets"
    assert "ZZZZZZ" not in findings[0].evidence
    assert "redacted" in findings[0].evidence


def test_checkov_parser_keeps_prose_unredacted_and_paths_relative():
    findings, _ = parse_checkov(_load("checkov-output.json"), FIXTURE)
    assert findings
    top = next((item for item in findings if "allowPrivilegeEscalation" in item.title), findings[0])
    assert "redacted" not in top.title.lower()
    assert top.scanner == "checkov"
    assert not top.file_path.startswith("/")
    assert top.line_start >= 1
    assert top.metadata["engine"] == "checkov"
    # Checkov often omits severity; the row records that the default was used.
    assert top.metadata["severity_source"] in {"scanner", "default"}


def test_syft_parser_emits_components_but_no_findings():
    payload = _load("syft-output.json")
    assert payload["artifacts"]
    adapter = SyftAdapter()
    run = adapter.run(FIXTURE) if _available(adapter) else None
    if run is None:
        pytest.skip("syft is not installed on this worker")
    assert run.findings == []
    assert run.result.status == "ran"
    assert "component" in run.result.detail


# ------------------------------------------------------- failure isolation


def test_missing_binary_is_skipped_not_failed(monkeypatch):
    monkeypatch.setattr(TrivyAdapter, "binary", lambda self: None)
    run = TrivyAdapter().run(FIXTURE)
    assert run.result.status == "skipped"
    assert "not installed" in run.result.detail


def test_timeout_is_recorded(monkeypatch):
    monkeypatch.setattr(TrivyAdapter, "binary", lambda self: "trivy")
    monkeypatch.setattr(TrivyAdapter, "version", lambda self: "0.76.2")
    monkeypatch.setattr(
        external_tools,
        "run_process",
        lambda *a, **k: RunResult(False, None, "", "", 12, failure="timeout"),
    )
    run = TrivyAdapter().run(FIXTURE)
    assert run.result.status == "timeout"


def test_cancellation_before_start(monkeypatch):
    monkeypatch.setattr(TrivyAdapter, "binary", lambda self: "trivy")
    monkeypatch.setattr(TrivyAdapter, "version", lambda self: "0.76.2")
    event = threading.Event()
    event.set()
    run = TrivyAdapter().run(FIXTURE, cancel=event)
    assert run.result.status == "cancelled"


def test_unparseable_output_fails_without_findings(monkeypatch):
    monkeypatch.setattr(TrivyAdapter, "binary", lambda self: "trivy")
    monkeypatch.setattr(TrivyAdapter, "version", lambda self: "0.76.2")
    monkeypatch.setattr(
        external_tools,
        "run_process",
        lambda *a, **k: RunResult(True, 0, "not json", "", 5),
    )
    run = TrivyAdapter().run(FIXTURE)
    assert run.result.status == "failed"
    assert run.findings == []


def test_partial_assessment_keeps_successful_results(monkeypatch):
    def failing_run(self, root, *, options=None, cancel=None):
        from app.scanners.adapters.base import ScannerRun
        from app.scanners.types import ToolResult

        return ScannerRun(result=ToolResult(tool=self.name, status="failed", detail="boom"))

    monkeypatch.setattr(TrivyAdapter, "run", failing_run)
    out = run_source_scan(FIXTURE, ["trivy", "static_checks"])
    assert out.coverage.partial is True
    assert "trivy" in (out.coverage.partial_reason or "")
    assert any(tool.tool == "static_checks" and tool.status == "ran" for tool in out.coverage.tools)


def test_dedupe_keeps_one_row_per_fingerprint():
    def row(severity: str) -> Finding:
        return Finding(
            scanner="trivy",
            rule_id="DS-0002",
            title="Image user should not be 'root'",
            severity=severity,
            file_path="Dockerfile",
            line_start=2,
        ).normalize()

    from app.scanners.types import ScanOutput

    output = ScanOutput(findings=[row("high"), row("low")])
    unique = output.dedupe()
    assert len(unique) == 1


# --------------------------------------------------------- real execution


@pytest.mark.skipif(not _available(TrivyAdapter()), reason="trivy not installed")
def test_trivy_executes_on_the_fixture_project():
    run = TrivyAdapter().run(FIXTURE, options=ScanOptions(depth="light"))
    assert run.result.status == "ran", run.result.detail
    assert run.result.findings > 0
    assert all(not finding.file_path.startswith("/") for finding in run.findings)


@pytest.mark.skipif(not _available(CheckovAdapter()), reason="checkov not installed")
def test_checkov_executes_on_the_fixture_project():
    run = CheckovAdapter().run(FIXTURE, options=ScanOptions(depth="light"))
    assert run.result.status == "ran", run.result.detail
    assert run.result.findings > 0


@pytest.mark.skipif(not _available(SyftAdapter()), reason="syft not installed")
def test_syft_inventories_components_without_findings():
    run = SyftAdapter().run(FIXTURE, options=ScanOptions(depth="light"))
    assert run.result.status == "ran"
    artifacts = (run.raw or {}).get("artifacts") or []
    assert artifacts, "syft must return the SBOM it built"
    assert run.result.findings == 0
