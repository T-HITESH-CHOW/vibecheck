"""Shared execution harness for external scanner binaries.

One place builds the environment, enforces the timeout and captures bounded
output. Adapters never pass a shell, never forward the worker's environment
(which holds Supabase and provider keys) and never accept argv from a request.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

MAX_STDOUT_BYTES = 32 * 1024 * 1024

# Only these variables reach a scanner process. Everything else — service keys,
# provider keys, GitHub tokens — stays in the worker.
SAFE_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    # Windows resolves `Path.home()` from USERPROFILE; without it a Python
    # scanner (checkov) raises before it can read a single file.
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
)


@dataclass
class RunResult:
    ok: bool
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: int
    failure: str | None = None


def safe_env(home: str) -> dict[str, str]:
    env = {key: os.environ[key] for key in SAFE_ENV_KEYS if key in os.environ}
    env.update(
        {
            "HOME": home,
            "TMP": home,
            "TEMP": home,
            "TMPDIR": home,
            # Scanner telemetry and update checks stay off: a scan must be
            # reproducible and must not phone home with repository data.
            "TRIVY_NO_PROGRESS": "true",
            "TRIVY_DISABLE_VEX_NOTICE": "true",
            "CHECKOV_NO_UPDATE": "true",
            "SYFT_CHECK_FOR_APP_UPDATE": "false",
            "NO_COLOR": "1",
            "CI": "1",
            "PYTHONIOENCODING": "utf-8",
        }
    )
    return env


def run_process(
    argv: list[str],
    *,
    cwd: Path,
    timeout: int,
    cancel: Any = None,
) -> RunResult:
    """Run one allowlisted command. Never raises for process-level failures."""
    started = time.monotonic()
    if cancel is not None and cancel.is_set():
        return RunResult(False, None, "", "", 0, failure="cancelled")

    home = tempfile.mkdtemp(prefix="vc-scan-")
    try:
        completed = subprocess.run(
            argv,
            cwd=str(cwd),
            env=safe_env(home),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            shell=False,
        )
        duration = int((time.monotonic() - started) * 1000)
        stdout = (completed.stdout or "")[:MAX_STDOUT_BYTES]
        stderr = (completed.stderr or "")[-4000:]
        return RunResult(True, completed.returncode, stdout, stderr, duration)
    except subprocess.TimeoutExpired as exc:
        duration = int((time.monotonic() - started) * 1000)
        return RunResult(False, None, (exc.stdout or "") if isinstance(exc.stdout, str) else "", "", duration, failure="timeout")
    except OSError as exc:
        duration = int((time.monotonic() - started) * 1000)
        return RunResult(False, None, "", str(exc)[:500], duration, failure=f"oserror: {exc.strerror or exc}")
    finally:
        try:
            import shutil

            shutil.rmtree(home, ignore_errors=True)
        except OSError:
            pass


def parse_json(stdout: str) -> Any:
    """Tolerant parse: scanners sometimes print a banner before the JSON body."""
    text = (stdout or "").strip()
    if not text:
        raise json.JSONDecodeError("empty output", text, 0)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        for opener in ("{", "["):
            index = text.find(opener)
            if index > 0:
                try:
                    return json.loads(text[index:])
                except json.JSONDecodeError:
                    continue
        raise


def version_line(argv: list[str], cwd: Path) -> str:
    result = run_process(argv, cwd=cwd, timeout=20)
    text = ((result.stdout or "") + "\n" + (result.stderr or "")).strip().splitlines()
    return text[0][:100] if text else "unknown"


__all__ = ["RunResult", "parse_json", "run_process", "safe_env", "version_line"]
