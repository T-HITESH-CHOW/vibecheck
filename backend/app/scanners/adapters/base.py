"""Scanner adapter contract.

Every external scanner implements the same three methods: probe (is this
runtime usable), run (scan a source tree) and describe (what it can cover).
The orchestration layer only knows these methods, so CodeQL, Trivy, Gitleaks,
Joern, Checkov, OSV-Scanner or ZAP can be added without touching the worker.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.scanners.types import Finding, ToolResult

DEPTHS = ("light", "standard", "deep")


@dataclass(frozen=True)
class ScanOptions:
    """Per-assessment scanner configuration, validated before it gets here."""

    depth: str = "standard"
    timeout_seconds: int | None = None
    exclude: tuple[str, ...] = ()
    languages: tuple[str, ...] = ()
    max_findings: int = 2000

    def budget(self, default: int) -> int:
        if self.timeout_seconds:
            return max(15, min(int(self.timeout_seconds), 900))
        depth_budget = {"light": 120, "standard": 300, "deep": 900}.get(self.depth, 300)
        return max(15, min(default, depth_budget))


@dataclass
class ScannerStatus:
    name: str
    available: bool
    version: str
    healthy: bool
    detail: str
    binary_path: str | None = None
    languages: tuple[str, ...] = ()
    checks: list[dict[str, Any]] = field(default_factory=list)
    config: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "available": self.available,
            "version": self.version,
            "healthy": self.healthy,
            "detail": self.detail,
            "binary_path": self.binary_path,
            "languages": list(self.languages),
            "checks": self.checks,
            "config": self.config,
        }


@dataclass
class ScannerRun:
    """Adapter output: normalized findings plus the honest execution record."""

    result: ToolResult
    findings: list[Finding] = field(default_factory=list)
    raw: dict[str, Any] | None = None
    languages: list[str] = field(default_factory=list)


class ScannerAdapter:
    """Base class. Subclasses never receive user-supplied argv."""

    name: str = "scanner"
    languages: tuple[str, ...] = ()

    def probe(self, *, deep: bool = False) -> ScannerStatus:  # pragma: no cover - interface
        raise NotImplementedError

    def run(
        self,
        root: Path,
        *,
        options: ScanOptions | None = None,
        cancel: threading.Event | None = None,
    ) -> ScannerRun:  # pragma: no cover - interface
        raise NotImplementedError
