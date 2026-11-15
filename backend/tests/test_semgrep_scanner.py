"""Semgrep as a real scanner.

These tests execute the installed Semgrep binary against harmless fixtures that
contain known-rule matches. Nothing is simulated: if Semgrep is not installed on
the machine the executable tests are skipped rather than passed.

The behaviour that must never regress: a run that did not happen is never
reported as completed, and a finding always carries the evidence it came from.
"""

from __future__ import annotations

import io
import json
import shutil
import threading
import time
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import app.storage as storage_module
from app.scanners.adapters import semgrep as semgrep_module
from app.scanners.adapters.base import ScanOptions
from app.scanners.adapters.semgrep import (
    LANGUAGE_EXTENSIONS,
    SemgrepAdapter,
    _version_tuple,
    detect_languages,
)
from app.scanners.engine import run_source_scan
from app.service import resolve_scanners
from app.worker import run_job

FIXTURES = Path(__file__).parent / "fixtures" / "semgrep"
SEMGREP_INSTALLED = shutil.which("semgrep") is not None
requires_semgrep = pytest.mark.skipif(
    not SEMGREP_INSTALLED, reason="semgrep is not installed on this machine"
)

EXPECTED_RULES = {
    "command-injection",
    "sql-string-concat",
    "tls-verify-disabled",
    "insecure-deserialization",
    "js-child-process",
    "dangerous-html",
    "java-runtime-exec",
    "go-shell-command",
    "php-shell-exec",
    "ruby-yaml-load",
    "c-unsafe-copy",
}


def copy_fixtures(destination: Path) -> Path:
    """Semgrep ignores directories named `tests`, so fixtures are copied out."""
    target = destination / "project"
    shutil.copytree(FIXTURES, target)
    return target


def rule_name(rule_id: str) -> str:
    return rule_id.rsplit(".", 1)[-1]


# --------------------------------------------------------------- installation


@requires_semgrep
def test_installation_detection_reports_binary_and_version() -> None:
    status = SemgrepAdapter().probe()

    assert status.available is True
    assert status.healthy is True
    assert status.binary_path and Path(status.binary_path).exists()
    assert _version_tuple(status.version)
    assert {check["name"] for check in status.checks} >= {"binary", "version"}


@requires_semgrep
def test_deep_probe_loads_the_bundled_ruleset() -> None:
    status = SemgrepAdapter().probe(deep=True)

    assert status.healthy is True, status.detail
    checks = {check["name"]: check for check in status.checks}
    assert checks["rules"]["status"] == "passed"


def test_missing_runtime_is_reported_and_never_a_success(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(semgrep_module, "resolve_binary", lambda _name: None)
    adapter = SemgrepAdapter()

    status = adapter.probe()
    assert status.available is False
    assert status.healthy is False
    assert "pip install semgrep" in status.detail

    run = adapter.run(tmp_path)
    assert run.result.status == "skipped"
    assert run.result.findings == 0
    assert "not installed" in run.result.detail
    assert run.findings == []


@requires_semgrep
def test_version_string_is_parsed() -> None:
    version = SemgrepAdapter().version()
    assert _version_tuple(version) >= (1, 0, 0)


# --------------------------------------------------------------------- scans


@requires_semgrep
def test_scan_finds_the_planted_defects(tmp_path: Path) -> None:
    root = copy_fixtures(tmp_path)
    run = SemgrepAdapter().run(root, options=ScanOptions(depth="light"))

    assert run.result.status == "ran", run.result.detail
    raw_count = len((run.raw or {}).get("results", []))
    assert raw_count == len(run.findings) == run.result.findings
    assert {rule_name(finding.rule_id) for finding in run.findings} == EXPECTED_RULES

    # The clean parameterised query in clean.py must not produce a finding.
    assert all("clean.py" not in (f.file_path or "") for f in run.findings)


@requires_semgrep
def test_scan_reports_relative_paths_and_line_numbers(tmp_path: Path) -> None:
    root = copy_fixtures(tmp_path)
    run = SemgrepAdapter().run(root)
    finding = next(
        f for f in run.findings if rule_name(f.rule_id) == "command-injection"
    )

    assert finding.file_path == "vulnerable.py"
    assert finding.line_start == 7  # os.system(cmd)
    assert finding.line_end >= finding.line_start
    assert finding.scanner == "semgrep"
    assert finding.severity in {"critical", "high", "medium", "low", "info"}
    assert finding.confidence in {"low", "medium", "high"}


@requires_semgrep
def test_normalization_keeps_cwe_owasp_and_code_context(tmp_path: Path) -> None:
    root = copy_fixtures(tmp_path)
    run = SemgrepAdapter().run(root)
    command_injection = next(
        f for f in run.findings if rule_name(f.rule_id) == "command-injection"
    )

    assert "CWE-78" in command_injection.metadata["cwe"]
    assert any("A03" in ref for ref in command_injection.metadata["owasp"])
    assert command_injection.metadata["detected_at"]
    assert command_injection.metadata["depth"] in {"light", "standard", "deep"}
    assert command_injection.metadata["scanner_version"] == run.result.version
    # Evidence is source context around the match, not an invented summary.
    assert "os.system(cmd)" in (command_injection.evidence or "")
    assert "7:" in (command_injection.evidence or "")
    assert command_injection.description
    assert command_injection.remediation


@requires_semgrep
def test_clean_tree_reports_no_findings_but_still_ran(tmp_path: Path) -> None:
    root = tmp_path / "clean"
    root.mkdir()
    (root / "query.py").write_text(
        'def get(cur, uid):\n    cur.execute("SELECT * FROM users WHERE id = %s", (uid,))\n',
        encoding="utf-8",
    )
    run = SemgrepAdapter().run(root)

    assert run.result.status == "ran"
    assert run.findings == []
    assert run.result.findings == 0


def test_empty_tree_is_skipped_with_a_reason(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("# nothing to scan\n", encoding="utf-8")
    run = SemgrepAdapter().run(tmp_path)

    assert run.result.status == "skipped"
    assert "No source files" in run.result.detail
    assert run.findings == []


def test_language_detection_covers_the_supported_set(tmp_path: Path) -> None:
    root = copy_fixtures(tmp_path)
    (root / "node_modules").mkdir()
    (root / "node_modules" / "ignored.js").write_text("eval(x)\n", encoding="utf-8")

    found = detect_languages(root)
    assert {"python", "javascript", "java", "go", "php", "ruby", "c"} <= set(found)
    assert all("node_modules" not in path for paths in found.values() for path in paths)
    assert set(found) <= set(LANGUAGE_EXTENSIONS)


def test_language_filter_excludes_everything_else(tmp_path: Path) -> None:
    root = copy_fixtures(tmp_path)
    run = SemgrepAdapter().run(root, options=ScanOptions(languages=("php",)))

    if run.result.status == "ran":
        assert {Path(f.file_path).suffix for f in run.findings} == {".php"}
    assert run.result.languages == ["php"] or run.result.status == "skipped"


# ------------------------------------------------------------- failure paths


class _FakeProcess:
    def __init__(self, argv, stdout=None, stderr=None, **_kwargs):
        self.pid = 999_999
        self.returncode = 0

    def poll(self):
        return 0

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self.returncode = -9


class _GarbageProcess(_FakeProcess):
    def __init__(self, argv, stdout=None, stderr=None, **kwargs):
        super().__init__(argv, stdout, stderr, **kwargs)
        if stdout is not None:
            stdout.write('{"results": [ this is not json')
            stdout.flush()


class _HangingProcess(_FakeProcess):
    def __init__(self, argv, stdout=None, stderr=None, **kwargs):
        super().__init__(argv, stdout, stderr, **kwargs)
        self.returncode = None
        self._alive = True

    def poll(self):
        return None if self._alive else self.returncode

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self._alive = False
        self.returncode = -9


def test_invalid_json_fails_without_fabricating_findings(monkeypatch, tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(semgrep_module, "_popen", _GarbageProcess)

    run = SemgrepAdapter().run(tmp_path)

    assert run.result.status == "failed"
    assert "unparsable JSON" in run.result.detail
    assert run.findings == []


def test_timeout_terminates_the_process(monkeypatch, tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(semgrep_module, "_popen", _HangingProcess)

    clock = {"now": 0.0}

    def monotonic() -> float:
        clock["now"] += 10.0
        return clock["now"]

    monkeypatch.setattr(
        semgrep_module,
        "time",
        SimpleNamespace(monotonic=monotonic, sleep=lambda _seconds: None),
    )

    run = SemgrepAdapter().run(tmp_path, options=ScanOptions(timeout_seconds=15))

    assert run.result.status == "timeout"
    assert "terminated" in run.result.detail
    assert run.findings == []


def test_cancellation_terminates_the_process(monkeypatch, tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(semgrep_module, "_popen", _HangingProcess)
    cancel = threading.Event()
    cancel.set()

    run = SemgrepAdapter().run(tmp_path, cancel=cancel)

    assert run.result.status == "cancelled"
    assert run.findings == []


# ------------------------------------------------------------------ engine


@requires_semgrep
def test_engine_records_semgrep_coverage_and_raw_output(tmp_path: Path) -> None:
    root = copy_fixtures(tmp_path)
    output = run_source_scan(root, ["semgrep"], ScanOptions(depth="light"))

    coverage = output.coverage.as_dict()
    assert coverage["scanners"]["semgrep"]["status"] == "ran"
    assert coverage["tool_runs"][0]["languages"]
    assert "semgrep" in output.raw_outputs
    assert any("default ignore list" in note for note in coverage["limitations"])
    assert output.findings


# ------------------------------------------------------------- persistence


def make_zip(entries: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


class FakeRepo:
    def __init__(self, scan: dict[str, Any], source: dict[str, Any]) -> None:
        self.scan = scan
        self.source = source
        self.findings: list[dict[str, Any]] = []
        self.evidence: list[dict[str, Any]] = []
        self.job_updates: list[dict[str, Any]] = []

    async def get_scan(self, scan_id: str):
        return dict(self.scan)

    async def get_source(self, source_id: str):
        return dict(self.source)

    async def update_scan(self, scan_id: str, values: dict[str, Any]) -> None:
        self.scan.update(values)

    async def finish_job(self, job_id: str, values: dict[str, Any]) -> None:
        self.job_updates.append(values)

    async def save_findings(self, scan: dict[str, Any], findings: list[Any]):
        saved = []
        for index, finding in enumerate(findings):
            row = finding.to_row(
                workspace_id=scan["workspace_id"],
                project_id=scan["project_id"],
                scan_id=scan["id"],
                source_id=scan.get("source_id"),
            )
            row["id"] = f"finding-{index}"
            saved.append(row)
        self.findings.extend(saved)
        return saved

    async def add_evidence(self, rows: list[dict[str, Any]]) -> None:
        self.evidence.extend(rows)


@pytest.fixture()
def isolated_storage(tmp_path, monkeypatch):
    settings = SimpleNamespace(
        source_storage_dir=str(tmp_path / "sources"),
        max_zip_bytes=10 * 1024 * 1024,
        max_extracted_bytes=50 * 1024 * 1024,
        max_file_count=5000,
        scanner_timeout_seconds=120,
    )
    monkeypatch.setattr(storage_module, "settings", settings)
    return tmp_path


@requires_semgrep
@pytest.mark.asyncio
async def test_worker_persists_semgrep_findings_and_raw_output(isolated_storage) -> None:
    archive = make_zip(
        {
            "app/handlers.py": (
                "import os\n\ndef run(cmd):\n    os.system(cmd)\n"
            ),
            "app/clean.py": 'def get(cur, uid):\n    cur.execute("SELECT 1 WHERE id = %s", (uid,))\n',
        }
    )
    path = storage_module.store_source("ws-1", "proj-1", "app.zip", archive)

    repo = FakeRepo(
        scan={
            "id": "scan-1",
            "workspace_id": "ws-1",
            "project_id": "proj-1",
            "source_id": "source-1",
            "status": "queued",
            "coverage": None,
            "findings_total": 0,
        },
        source={"id": "source-1", "storage_path": path},
    )

    await run_job(repo, {"id": "job-1", "scan_id": "scan-1", "kind": "semgrep"})

    assert repo.job_updates[-1]["status"] == "completed", repo.job_updates[-1]
    assert [row["scanner"] for row in repo.findings] == ["semgrep"]
    row = repo.findings[0]
    assert row["file_path"] == "app/handlers.py"
    assert row["line_start"] == 4
    assert row["rule_id"].endswith("command-injection")
    assert row["metadata"]["cwe"] == ["CWE-78"]
    assert row["scanner_version"] and _version_tuple(row["scanner_version"])

    raw_dir = Path(isolated_storage / "sources" / "raw")
    assert (raw_dir / "scan-1-semgrep.json").is_file()
    coverage = repo.scan["coverage"]
    semgrep_run = next(run for run in coverage["tool_runs"] if run["tool"] == "semgrep")
    assert semgrep_run["raw_ref"] and Path(semgrep_run["raw_ref"]).is_file()


@pytest.mark.asyncio
async def test_worker_never_marks_a_missing_scanner_completed(
    isolated_storage, monkeypatch
) -> None:
    archive = make_zip({"app/main.py": "x = 1\n"})
    path = storage_module.store_source("ws-1", "proj-1", "app.zip", archive)

    monkeypatch.setattr(semgrep_module, "resolve_binary", lambda _name: None)

    repo = FakeRepo(
        scan={
            "id": "scan-2",
            "workspace_id": "ws-1",
            "project_id": "proj-1",
            "source_id": "source-1",
            "status": "queued",
            "coverage": None,
            "findings_total": 0,
        },
        source={"id": "source-1", "storage_path": path},
    )

    await run_job(repo, {"id": "job-2", "scan_id": "scan-2", "kind": "semgrep"})

    assert repo.job_updates[-1]["status"] == "skipped"
    coverage = repo.scan["coverage"]
    assert coverage["scanners"]["semgrep"]["status"] == "skipped"
    assert "not installed" in coverage["scanners"]["semgrep"]["detail"]
    assert any("semgrep" in note for note in coverage["limitations"])


# ------------------------------------------------------------ scan selection


def test_disabling_semgrep_removes_its_job() -> None:
    kinds, requested = resolve_scanners(None, {"enabled": False, "depth": "standard"})

    assert "semgrep" not in kinds
    assert "native_secrets" in kinds
    assert requested["semgrep"]["enabled"] is False
    assert requested["scanners"] == kinds


def test_selection_records_depth_and_exclusions() -> None:
    kinds, requested = resolve_scanners(
        ["semgrep", "native_secrets"],
        {"enabled": True, "depth": "deep", "exclude": ["fixtures"], "timeout_seconds": 240},
    )

    assert kinds == ["native_secrets", "semgrep"]
    assert requested["semgrep"] == {
        "enabled": True,
        "depth": "deep",
        "timeout_seconds": 240,
        "exclude": ["fixtures"],
        "languages": [],
    }


def test_unknown_scanner_is_rejected() -> None:
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as excinfo:
        resolve_scanners(["definitely-not-a-scanner"], None)
    assert excinfo.value.status_code == 422


def test_api_scanner_shape_matches_the_console() -> None:
    import asyncio

    from app.api import get_scanner, list_scanners

    listing = asyncio.run(list_scanners())
    assert isinstance(listing["scanners"], list)
    names = {item["name"] for item in listing["scanners"]}
    assert {"semgrep", "native_secrets", "gitleaks", "osv"} <= names

    semgrep = asyncio.run(get_scanner("semgrep"))["scanner"]
    # The fields the console renders; all must exist even when unavailable.
    for key in ("available", "version", "healthy", "detail", "binary_path", "languages", "checks"):
        assert key in semgrep
