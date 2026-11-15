"""Semgrep adapter.

The engine is executed as an allowlisted binary with an argv built here from
validated values. No shell is involved, no repository script is executed and
the process is terminated as a group on timeout or cancellation.

Everything Semgrep reports is mapped into the VibeCheck finding schema; raw
JSON is preserved separately for auditing and is never trusted for severity,
confidence or impact claims we cannot support.
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.config import settings
from app.scanners.adapters.base import (
    DEPTHS,
    ScannerAdapter,
    ScannerRun,
    ScannerStatus,
    ScanOptions,
)
from app.scanners.redact import redact_text
from app.scanners.registry import resolve_binary
from app.scanners.types import Finding, ToolResult

RULES_DIR = Path(__file__).resolve().parents[2] / "rules"
MAX_JSON_BYTES = 32 * 1024 * 1024
MAX_CONTEXT_LINES = 6
MAX_CONTEXT_CHARS = 900

# Extensions Semgrep understands in this deployment. A file whose extension is
# absent is not scanned, and the coverage record says so rather than implying
# whole-repository coverage.
LANGUAGE_EXTENSIONS: dict[str, tuple[str, ...]] = {
    "python": (".py",),
    "javascript": (".js", ".jsx", ".mjs", ".cjs"),
    "typescript": (".ts", ".tsx"),
    "java": (".java",),
    "go": (".go",),
    "php": (".php",),
    "ruby": (".rb",),
    "c": (".c", ".h"),
    "cpp": (".cpp", ".cc", ".cxx", ".hpp", ".hh"),
}

DEFAULT_EXCLUDES = (
    "node_modules",
    ".git",
    "vendor",
    "dist",
    "build",
    ".next",
    "venv",
    ".venv",
    "__pycache__",
    "coverage",
    ".tools",
)

# Seam for tests: production always spawns the real engine.
_popen = subprocess.Popen

DEPTH_LIMITS = {
    "light": {"max_target_bytes": 500_000, "max_memory_mb": 1024},
    "standard": {"max_target_bytes": 2_000_000, "max_memory_mb": 2048},
    "deep": {"max_target_bytes": 5_000_000, "max_memory_mb": 4096},
}


def _utcnow() -> str:
    return datetime.now(tz=timezone.utc).isoformat()


def detect_languages(root: Path, exclude: tuple[str, ...] = ()) -> dict[str, list[str]]:
    """Map supported language -> relative sample files, skipping vendor trees."""
    skipped = {part.lower() for part in DEFAULT_EXCLUDES} | {
        part.strip().strip("/").lower() for part in exclude if part.strip()
    }
    found: dict[str, list[str]] = {}
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        parts = {part.lower() for part in path.parts}
        if parts & skipped:
            continue
        suffix = path.suffix.lower()
        for language, extensions in LANGUAGE_EXTENSIONS.items():
            if suffix in extensions:
                found.setdefault(language, []).append(str(path.relative_to(root)))
                break
        if sum(len(values) for values in found.values()) > 5000:
            break
    return found


def _version_tuple(text: str) -> tuple[int, ...]:
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", text or "")
    if not match:
        return ()
    return tuple(int(part) for part in match.groups())


def _terminate(process: subprocess.Popen[str]) -> None:
    """Kill the scanner and anything it spawned."""
    if process.poll() is not None:
        return
    try:
        if os.name == "posix":
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
        else:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(process.pid)],
                capture_output=True,
                check=False,
                shell=False,
            )
    except (OSError, ProcessLookupError):
        pass
    finally:
        try:
            process.kill()
        except OSError:
            pass


def _read_context(root: Path, relative_path: str, line_start: int, line_end: int) -> str:
    """Bounded, redacted source context for a match. Never raises."""
    if not relative_path or line_start <= 0:
        return ""
    candidate = (root / relative_path).resolve()
    try:
        candidate.relative_to(root.resolve())
    except ValueError:
        return ""
    try:
        if not candidate.is_file() or candidate.stat().st_size > 512 * 1024:
            return ""
        lines = candidate.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return ""

    start = max(1, line_start - 2)
    end = min(len(lines), max(line_end, line_start) + 2, start + MAX_CONTEXT_LINES)
    snippet = "\n".join(f"{number}: {lines[number - 1]}" for number in range(start, end + 1))
    return redact_text(snippet)[:MAX_CONTEXT_CHARS]


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if item]
    return []


def _cwe_ids(metadata: dict[str, Any]) -> list[str]:
    ids: list[str] = []
    for entry in _as_list(metadata.get("cwe")):
        match = re.search(r"CWE-\d+", entry)
        if match and match.group(0) not in ids:
            ids.append(match.group(0))
    return ids


def _owasp_refs(metadata: dict[str, Any]) -> list[str]:
    refs: list[str] = []
    for entry in _as_list(metadata.get("owasp")):
        text = entry.strip()
        if text and text not in refs:
            refs.append(text[:120])
    return refs


def _map_severity(extra: dict[str, Any]) -> str:
    raw = str(extra.get("severity") or "").upper()
    metadata = extra.get("metadata") or {}
    impact = str(metadata.get("impact") or "").upper()
    if impact in {"HIGH", "CRITICAL"}:
        return "high"
    if raw in {"ERROR", "CRITICAL"}:
        return "high"
    if raw == "WARNING":
        return "medium"
    if raw == "INFO":
        return "low"
    return "medium"


def _map_confidence(extra: dict[str, Any]) -> str:
    metadata = extra.get("metadata") or {}
    raw = str(metadata.get("confidence") or "").upper()
    if raw == "HIGH":
        return "high"
    if raw == "LOW":
        return "low"
    return "medium"


def _title(message: str, metadata: dict[str, Any], rule_id: str) -> str:
    explicit = metadata.get("title")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()[:200]
    first = re.split(r"(?<=[.!?])\s", (message or "").strip(), maxsplit=1)[0]
    return (first or rule_id)[:200]


def _remediation(metadata: dict[str, Any]) -> str:
    for key in ("remediation", "fix"):
        value = metadata.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()[:2000]
    return "Review the matched code path against the rule message before changing it."


class SemgrepAdapter(ScannerAdapter):
    name = "semgrep"
    languages = tuple(LANGUAGE_EXTENSIONS)

    # ------------------------------------------------------------------ probe
    def _binary(self) -> str | None:
        return resolve_binary("semgrep")

    def version(self) -> str:
        binary = self._binary()
        if not binary:
            return "not installed"
        for flag in ("--version", "version"):
            try:
                completed = subprocess.run(
                    [binary, flag],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                    shell=False,
                )
            except (OSError, subprocess.SubprocessError):
                continue
            lines = (completed.stdout or completed.stderr or "").strip().splitlines()
            if lines:
                return lines[0][:80]
        return "unknown"

    def probe(self, *, deep: bool = False) -> ScannerStatus:
        binary = self._binary()
        if not binary:
            return ScannerStatus(
                name=self.name,
                available=False,
                version="not installed",
                healthy=False,
                detail=(
                    "semgrep is not installed on this worker. Install it with "
                    "`pip install semgrep==1.182.1` (or place the binary in "
                    "SCANNER_BIN) and restart the worker."
                ),
                languages=self.languages,
            )

        version = self.version()
        checks: list[dict[str, Any]] = [
            {"name": "binary", "status": "passed", "detail": binary},
            {"name": "version", "status": "passed", "detail": version},
        ]

        if not _version_tuple(version):
            return ScannerStatus(
                name=self.name,
                available=True,
                version=version,
                healthy=False,
                detail="The semgrep binary answered with an unrecognisable version string.",
                binary_path=binary,
                languages=self.languages,
                checks=checks,
            )

        if not RULES_DIR.is_dir() or not any(RULES_DIR.glob("*.yml")):
            checks.append(
                {"name": "rules", "status": "failed", "detail": f"{RULES_DIR} has no rule file"}
            )
            return ScannerStatus(
                name=self.name,
                available=True,
                version=version,
                healthy=False,
                detail="The bundled Semgrep ruleset is missing, so no rule could run.",
                binary_path=binary,
                languages=self.languages,
                checks=checks,
            )

        if deep:
            rules_ok, rules_detail = self._validate_rules(binary)
            checks.append(
                {
                    "name": "rules",
                    "status": "passed" if rules_ok else "failed",
                    "detail": rules_detail,
                }
            )
            if not rules_ok:
                return ScannerStatus(
                    name=self.name,
                    available=True,
                    version=version,
                    healthy=False,
                    detail=rules_detail,
                    binary_path=binary,
                    languages=self.languages,
                    checks=checks,
                )

        return ScannerStatus(
            name=self.name,
            available=True,
            version=version,
            healthy=True,
            detail=f"Semgrep {version} is installed and the bundled ruleset is present.",
            binary_path=binary,
            languages=self.languages,
            checks=checks,
            config={
                "rule_source": "bundled",
                "rules_path": str(RULES_DIR),
                "depths": list(DEPTHS),
            },
        )

    def _validate_rules(self, binary: str) -> tuple[bool, str]:
        """Load the ruleset with --dryrun so a broken rule file is caught early."""
        with tempfile.TemporaryDirectory() as scratch:
            target = Path(scratch) / "target"
            target.mkdir()
            (target / "placeholder.py").write_text("x = 1\n", encoding="utf-8")
            argv = [
                binary,
                "scan",
                "--config",
                str(RULES_DIR),
                "--json",
                "--dryrun",
                "--metrics=off",
                "--disable-version-check",
                "--quiet",
                str(target),
            ]
            try:
                completed = subprocess.run(
                    argv,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                    shell=False,
                    cwd=scratch,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                return False, f"The ruleset could not be loaded: {exc}"

        try:
            payload = json.loads(completed.stdout or "{}")
        except json.JSONDecodeError:
            return False, "Semgrep did not return JSON while loading the ruleset."

        errors = payload.get("errors") or []
        if errors:
            message = str(errors[0].get("message") or "unknown rule error")[:300]
            return False, f"The bundled ruleset failed to load: {message}"
        return True, "Bundled ruleset loads cleanly."

    # -------------------------------------------------------------------- run
    def run(
        self,
        root: Path,
        *,
        options: ScanOptions | None = None,
        cancel=None,
    ) -> ScannerRun:
        options = options or ScanOptions()
        binary = self._binary()
        result = ToolResult(tool=self.name, version=self.version())

        if not binary:
            result.status = "skipped"
            result.detail = (
                "semgrep is not installed on this worker, so no code rule ran. "
                "This is not a clean result."
            )
            return ScannerRun(result=result)

        # Semgrep runs with a scratch cwd, so the target has to be absolute or
        # the engine reports "Invalid scanning root".
        try:
            root = root.resolve()
        except OSError:
            root = root.absolute()
        if not root.is_dir():
            result.status = "failed"
            result.detail = "The scan target directory no longer exists."
            return ScannerRun(result=result)

        languages = detect_languages(root, options.exclude)
        wanted = options.languages or tuple(languages)
        selected = {
            language: files
            for language, files in languages.items()
            if language in wanted
        }
        result.languages = sorted(selected)
        if not selected:
            result.status = "skipped"
            result.detail = (
                "No source files in a language this Semgrep ruleset supports "
                f"({', '.join(LANGUAGE_EXTENSIONS)}), so nothing was scanned."
            )
            return ScannerRun(result=result)

        depth = options.depth if options.depth in DEPTH_LIMITS else "standard"
        limits = DEPTH_LIMITS[depth]
        budget = options.budget(settings.scanner_timeout_seconds)
        excludes = tuple(DEFAULT_EXCLUDES) + tuple(e for e in options.exclude if e.strip())

        argv = [
            binary,
            "scan",
            "--config",
            str(RULES_DIR),
            "--json",
            "--metrics=off",
            "--disable-version-check",
            "--quiet",
            "--timeout",
            str(min(budget, 300)),
            "--max-target-bytes",
            str(limits["max_target_bytes"]),
            "--max-memory",
            str(limits["max_memory_mb"]),
        ]
        for pattern in excludes:
            argv.extend(["--exclude", pattern])
        if options.languages:
            # Restrict the actual scan, not just the report: a language filter
            # that only hides results would still be spending time elsewhere.
            for language in sorted(selected):
                for extension in LANGUAGE_EXTENSIONS[language]:
                    argv.extend(["--include", f"*{extension}"])
        argv.append(str(root))

        started = time.monotonic()
        # A scratch cwd keeps a repository's own .semgrepignore out of the run.
        # Output goes to files rather than pipes: Semgrep writes progress while
        # it runs, and an unread pipe would block the engine instead of letting
        # this loop enforce its timeout.
        with tempfile.TemporaryDirectory() as scratch:
            out_path = Path(scratch) / "semgrep.json"
            err_path = Path(scratch) / "semgrep.err"
            out_handle = out_path.open("w", encoding="utf-8", errors="ignore")
            err_handle = err_path.open("w", encoding="utf-8", errors="ignore")
            try:
                process = _popen(
                    argv,
                    stdout=out_handle,
                    stderr=err_handle,
                    stdin=subprocess.DEVNULL,
                    cwd=scratch,
                    shell=False,
                    start_new_session=(os.name == "posix"),
                )
            except OSError as exc:
                out_handle.close()
                err_handle.close()
                result.status = "failed"
                result.detail = f"Semgrep could not start: {exc}"
                result.duration_ms = int((time.monotonic() - started) * 1000)
                return ScannerRun(result=result)

            deadline = started + budget
            termination: str | None = None
            try:
                while process.poll() is None:
                    if cancel is not None and cancel.is_set():
                        termination = "cancelled"
                        _terminate(process)
                        break
                    if time.monotonic() > deadline:
                        termination = "timeout"
                        _terminate(process)
                        break
                    try:
                        if out_path.exists() and out_path.stat().st_size > MAX_JSON_BYTES:
                            termination = "oversize"
                            _terminate(process)
                            break
                    except OSError:
                        pass
                    time.sleep(0.2)
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                _terminate(process)
                process.wait(timeout=10)
            finally:
                out_handle.close()
                err_handle.close()

            result.duration_ms = int((time.monotonic() - started) * 1000)
            result.exit_code = process.returncode
            try:
                stdout = out_path.read_text(encoding="utf-8", errors="ignore") if out_path.exists() else ""
            except OSError:
                stdout = ""
            try:
                stderr = err_path.read_text(encoding="utf-8", errors="ignore") if err_path.exists() else ""
            except OSError:
                stderr = ""

        if termination == "oversize":
            result.status = "failed"
            result.detail = "Semgrep output exceeded the JSON size limit."
            return ScannerRun(result=result)

        if termination == "cancelled":
            result.status = "cancelled"
            result.detail = "The run was cancelled and Semgrep was terminated."
            return ScannerRun(result=result)
        if termination == "timeout":
            result.status = "timeout"
            result.detail = (
                f"Semgrep exceeded its {budget}s budget and was terminated. "
                "No result from this run can be treated as complete."
            )
            return ScannerRun(result=result)

        stdout = stdout or ""

        try:
            payload = json.loads(stdout or "{}")
        except json.JSONDecodeError:
            result.status = "failed"
            result.detail = "Semgrep returned unparsable JSON."
            return ScannerRun(result=result, raw={"stderr": (stderr or "")[:2000]})

        if not isinstance(payload, dict):
            result.status = "failed"
            result.detail = "Semgrep returned JSON that is not an object."
            return ScannerRun(result=result)

        errors = payload.get("errors") or []
        fatal = [
            error
            for error in errors
            if str(error.get("level", "error")).lower() == "error"
            and int(error.get("code") or 0) in {2, 3, 5, 7}
        ]
        if fatal:
            result.status = "failed"
            result.detail = (
                "Semgrep could not run the ruleset: "
                + str(fatal[0].get("message") or "unknown error")[:400]
            )
            return ScannerRun(result=result, raw=payload)

        raw_results = payload.get("results") or []
        if not isinstance(raw_results, list):
            result.status = "failed"
            result.detail = "Semgrep returned a results field that is not a list."
            return ScannerRun(result=result, raw=payload)

        findings: list[Finding] = []
        for item in raw_results[: max(1, options.max_findings)]:
            if not isinstance(item, dict):
                continue
            extra = item.get("extra") or {}
            metadata = extra.get("metadata") or {}
            start = (item.get("start") or {}).get("line") or 0
            end = (item.get("end") or {}).get("line") or start
            path = _relative(root, str(item.get("path") or ""))
            message = str(extra.get("message") or "")
            rule_id = str(item.get("check_id") or "semgrep.unknown")
            context = _read_context(root, path, int(start), int(end))
            cwe = _cwe_ids(metadata)
            owasp = _owasp_refs(metadata)

            findings.append(
                Finding(
                    scanner=self.name,
                    rule_id=rule_id,
                    title=_title(message, metadata, rule_id),
                    severity=_map_severity(extra),
                    category="code",
                    confidence=_map_confidence(extra),
                    description=message[:4000],
                    file_path=path[:400],
                    line_start=int(start),
                    line_end=int(end),
                    remediation=_remediation(metadata),
                    evidence=(context or redact_text(str(extra.get("lines") or "")))[
                        :MAX_CONTEXT_CHARS
                    ],
                    metadata={
                        "scanner_version": result.version,
                        "cwe": cwe,
                        "owasp": owasp,
                        "references": _as_list(metadata.get("references"))[:10],
                        "semgrep_fingerprint": extra.get("fingerprint"),
                        "semgrep_severity": extra.get("severity"),
                        "rule_path": metadata.get("semgrep.dev", {}).get("rule", {}).get("rule_id")
                        if isinstance(metadata.get("semgrep.dev"), dict)
                        else None,
                        "detected_at": _utcnow(),
                        "depth": depth,
                        "language": _language_for(path),
                    },
                ).normalize()
            )

        result.findings = len(findings)
        result.status = "ran"
        scanned = payload.get("paths", {}).get("scanned") or []
        result.detail = (
            f"{len(findings)} rule matches in {len(scanned)} scanned file(s); "
            f"languages: {', '.join(result.languages) or 'none'}; depth: {depth}"
        )
        return ScannerRun(result=result, findings=findings, raw=payload, languages=result.languages)


def _relative(root: Path, path: str) -> str:
    """Store repository-relative paths so a finding is portable between hosts."""
    if not path:
        return ""
    try:
        relative = str(Path(path).resolve().relative_to(root))
    except (ValueError, OSError):
        return path.replace("\\", "/")
    # POSIX separators keep a finding portable between Linux workers and
    # Windows development machines.
    return relative.replace("\\", "/")


def _language_for(path: str) -> str:
    suffix = Path(path).suffix.lower()
    for language, extensions in LANGUAGE_EXTENSIONS.items():
        if suffix in extensions:
            return language
    return "unknown"


def semgrep_status(*, deep: bool = False) -> ScannerStatus:
    return SemgrepAdapter().probe(deep=deep)


__all__ = [
    "SemgrepAdapter",
    "detect_languages",
    "semgrep_status",
    "LANGUAGE_EXTENSIONS",
    "RULES_DIR",
]
