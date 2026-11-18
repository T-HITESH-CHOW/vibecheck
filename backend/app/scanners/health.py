"""Scanner health: what is installed, what version, and whether it can run.

Probing spawns a process, so results are cached for a short window. A deep probe
(the one that loads the rule set) is only run on request, because it costs a few
seconds on the first call.
"""

from __future__ import annotations

import threading
import time
from typing import Any

from app.scanners.adapters.base import ScannerAdapter, ScannerStatus
from app.scanners.adapters.external_tools import (
    CheckovAdapter,
    SyftAdapter,
    TrivyAdapter,
)
from app.scanners.adapters.semgrep import SemgrepAdapter
from app.scanners.registry import TOOLS, resolve_binary, version_of

TTL_SECONDS = 60

ADAPTERS: dict[str, ScannerAdapter] = {
    "semgrep": SemgrepAdapter(),
    "trivy": TrivyAdapter(),
    "checkov": CheckovAdapter(),
    "syft": SyftAdapter(),
}

_cache: dict[tuple[str, bool], tuple[float, dict[str, Any]]] = {}
_lock = threading.Lock()


def adapter_for(name: str) -> ScannerAdapter | None:
    return ADAPTERS.get(name)


def _builtin_status(name: str) -> ScannerStatus:
    spec = TOOLS[name]
    if not spec.binary:
        return ScannerStatus(
            name=name,
            available=True,
            version="builtin",
            healthy=True,
            detail=spec.purpose,
            languages=(),
            config={"rule_source": "bundled", "timeout_seconds": spec.timeout_seconds},
        )
    binary = resolve_binary(spec.binary)
    version = version_of(name) if binary else "not installed"
    return ScannerStatus(
        name=name,
        available=bool(binary),
        version=version,
        healthy=bool(binary),
        detail=(
            spec.purpose
            if binary
            else f"{spec.binary} is not installed on this worker, so this check cannot run."
        ),
        binary_path=binary,
        languages=(),
        config={
            "rule_source": f"bundled ({spec.binary})",
            "timeout_seconds": spec.timeout_seconds,
        },
    )


def scanner_status(name: str, *, deep: bool = False, refresh: bool = False) -> dict[str, Any]:
    if name not in TOOLS:
        raise KeyError(name)

    key = (name, deep)
    now = time.monotonic()
    if not refresh:
        with _lock:
            cached = _cache.get(key)
        if cached and now - cached[0] < TTL_SECONDS:
            return cached[1]

    adapter = adapter_for(name)
    status = adapter.probe(deep=deep) if adapter else _builtin_status(name)
    payload = status.as_dict()
    with _lock:
        _cache[key] = (now, payload)
    return payload


def scanner_statuses(*, deep: bool = False, refresh: bool = False) -> list[dict[str, Any]]:
    return [
        scanner_status(name, deep=deep, refresh=refresh)
        for name in TOOLS
    ]


def scanner_versions() -> dict[str, str]:
    return {item["name"]: item["version"] for item in scanner_statuses()}


def clear_cache() -> None:
    with _lock:
        _cache.clear()


__all__ = [
    "ADAPTERS",
    "adapter_for",
    "clear_cache",
    "scanner_status",
    "scanner_statuses",
    "scanner_versions",
]
