"""Declarative tool registry.

OmniRoute may only select tools declared here. Each entry states what the tool
does, which frameworks and assessment types it supports, the permission it
needs, its schemas and its execution limits. Availability is *probed*, never
assumed: a tool reported as available must have its executable resolvable (or
be a pure-Python built-in).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from app.scanners.registry import availability as scanner_availability
from app.scanners.registry import version_of

# Probing a version spawns `<tool> --version`. The catalogue is read on every
# OmniRoute page load, so the answer is cached for a few minutes instead of
# paying a process spawn per request.
_VERSION_TTL_SECONDS = 300
_version_cache: dict[str, tuple[float, str]] = {}


def cached_version(kind: str) -> str:
    now = time.monotonic()
    hit = _version_cache.get(kind)
    if hit and now - hit[0] < _VERSION_TTL_SECONDS:
        return hit[1]
    value = version_of(kind)
    _version_cache[kind] = (now, value)
    return value


def clear_version_cache() -> None:
    _version_cache.clear()

ASSESSMENT_TYPES = (
    "framework_detection",
    "contract_mapping",
    "authorization",
    "source_static",
    "secret_scan",
    "dependency_scan",
    "configuration",
    "evidence_analysis",
)


@dataclass(frozen=True)
class ToolDefinition:
    id: str
    name: str
    purpose: str
    assessment_types: tuple[str, ...]
    permissions: tuple[str, ...]
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    frameworks: tuple[str, ...] = ("*",)
    limits: dict[str, Any] = field(default_factory=dict)
    executor: str = "builtin"
    scanner_kind: str | None = None
    #: True when the tool needs a stored source snapshot to execute.
    needs_source: bool = False
    #: True when creating the plan is enough to execute it (no archive needed).
    self_contained: bool = True

    def available(self) -> tuple[bool, str]:
        if self.scanner_kind:
            ok = bool(scanner_availability().get(self.scanner_kind, False))
            return ok, "" if ok else f"{self.scanner_kind} executable was not found."
        return True, ""

    def version(self) -> str:
        if self.scanner_kind:
            return cached_version(self.scanner_kind)
        return "builtin"

    def as_dict(self) -> dict[str, Any]:
        ok, reason = self.available()
        return {
            "id": self.id,
            "name": self.name,
            "purpose": self.purpose,
            "assessment_types": list(self.assessment_types),
            "permissions": list(self.permissions),
            "frameworks": list(self.frameworks),
            "input_schema": self.input_schema,
            "output_schema": self.output_schema,
            "limits": self.limits,
            "available": ok,
            "unavailable_reason": reason or None,
            "execution_status": "available" if ok else "unavailable",
            "version": self.version(),
            "needs_source": self.needs_source,
        }


TOOLS: dict[str, ToolDefinition] = {
    "framework_detection": ToolDefinition(
        id="framework_detection",
        name="Framework detection",
        purpose="Identify frameworks, versions and configuration files from the project tree.",
        assessment_types=("framework_detection",),
        permissions=("read:file-list",),
        input_schema={"type": "object", "properties": {"files": {"type": "array"}}},
        output_schema={"type": "object", "properties": {"frameworks": {"type": "array"}}},
        limits={"timeout_seconds": 20},
    ),
    "contract_mapping": ToolDefinition(
        id="contract_mapping",
        name="Contract mapping",
        purpose="Map approved security requirements to files and components of the application.",
        assessment_types=("contract_mapping",),
        permissions=("read:file-list", "read:contract"),
        input_schema={"type": "object", "properties": {"files": {"type": "array"}}},
        output_schema={"type": "object", "properties": {"mappings": {"type": "array"}}},
        limits={"timeout_seconds": 20},
    ),
    "tenant_isolation_proof": ToolDefinition(
        id="tenant_isolation_proof",
        name="Tenant isolation proof",
        purpose=(
            "Run the deterministic synthetic tenant-isolation scenarios against the "
            "bundled fixture. Results come from executing the fixture's authorization rules."
        ),
        assessment_types=("authorization",),
        permissions=("execute:local-fixture",),
        input_schema={"type": "object", "properties": {"fixture_version": {"type": "string"}}},
        output_schema={
            "type": "object",
            "properties": {"results": {"type": "array"}, "fixture_version": {"type": "string"}},
        },
        limits={"timeout_seconds": 30, "retryable": False},
        self_contained=True,
    ),
    "native_secrets": ToolDefinition(
        id="native_secrets",
        name="Built-in secret patterns",
        purpose="Credential pattern detection with redaction.",
        assessment_types=("secret_scan",),
        permissions=("read:source",),
        input_schema={"type": "object", "properties": {"source_root": {"type": "string"}}},
        output_schema={"type": "object", "properties": {"findings": {"type": "integer"}}},
        limits={"timeout_seconds": 60},
        executor="source_scan",
        scanner_kind="native_secrets",
        needs_source=True,
        self_contained=False,
    ),
    "static_checks": ToolDefinition(
        id="static_checks",
        name="Built-in static checks",
        purpose="High-signal source patterns for access control, configuration and unsafe sinks.",
        assessment_types=("source_static", "authorization", "configuration"),
        permissions=("read:source",),
        input_schema={"type": "object", "properties": {"source_root": {"type": "string"}}},
        output_schema={"type": "object", "properties": {"findings": {"type": "integer"}}},
        limits={"timeout_seconds": 60},
        executor="source_scan",
        scanner_kind="static_checks",
        needs_source=True,
        self_contained=False,
    ),
    "semgrep": ToolDefinition(
        id="semgrep",
        name="Semgrep",
        purpose="Rule-based static analysis against the bundled rule set.",
        assessment_types=("source_static",),
        permissions=("read:source",),
        input_schema={"type": "object", "properties": {"source_root": {"type": "string"}}},
        output_schema={"type": "object", "properties": {"findings": {"type": "integer"}}},
        limits={"timeout_seconds": 240},
        executor="source_scan",
        scanner_kind="semgrep",
        needs_source=True,
        self_contained=False,
    ),
    "gitleaks": ToolDefinition(
        id="gitleaks",
        name="Gitleaks",
        purpose="Secret detection across tracked files.",
        assessment_types=("secret_scan",),
        permissions=("read:source",),
        input_schema={"type": "object", "properties": {"source_root": {"type": "string"}}},
        output_schema={"type": "object", "properties": {"findings": {"type": "integer"}}},
        limits={"timeout_seconds": 180},
        executor="source_scan",
        scanner_kind="gitleaks",
        needs_source=True,
        self_contained=False,
    ),
    "osv": ToolDefinition(
        id="osv",
        name="OSV-Scanner",
        purpose="Dependency advisories from lockfiles, with reachability left unclaimed.",
        assessment_types=("dependency_scan",),
        permissions=("read:source",),
        input_schema={"type": "object", "properties": {"source_root": {"type": "string"}}},
        output_schema={"type": "object", "properties": {"findings": {"type": "integer"}}},
        limits={"timeout_seconds": 240},
        executor="source_scan",
        scanner_kind="osv",
        needs_source=True,
        self_contained=False,
    ),
    "http_headers": ToolDefinition(
        id="http_headers",
        name="HTTP security configuration",
        purpose="Read-only header, TLS and transport observations for an authorized URL.",
        assessment_types=("configuration",),
        permissions=("network:authorized-target",),
        input_schema={"type": "object", "properties": {"target_url": {"type": "string"}}},
        output_schema={"type": "object", "properties": {"findings": {"type": "integer"}}},
        limits={"timeout_seconds": 30},
        executor="http_headers",
        self_contained=False,
    ),
    "evidence_analysis": ToolDefinition(
        id="evidence_analysis",
        name="Evidence analysis",
        purpose="Correlate execution results, identify contradictions and list coverage gaps.",
        assessment_types=("evidence_analysis",),
        permissions=("read:execution-records",),
        input_schema={"type": "object", "properties": {"executions": {"type": "array"}}},
        output_schema={"type": "object", "properties": {"confirmed": {"type": "array"}}},
        limits={"timeout_seconds": 20},
    ),
}

#: Fixed execution order used by the deterministic planner.
DETERMINISTIC_ORDER = (
    "framework_detection",
    "contract_mapping",
    "static_checks",
    "native_secrets",
    "semgrep",
    "gitleaks",
    "osv",
    "http_headers",
    "tenant_isolation_proof",
    "evidence_analysis",
)


def get_tool(tool_id: str) -> ToolDefinition | None:
    return TOOLS.get(tool_id)


def tool_ids() -> tuple[str, ...]:
    return tuple(TOOLS)


def catalogue() -> list[dict[str, Any]]:
    return [TOOLS[tool_id].as_dict() for tool_id in TOOLS]


def available_tools() -> list[str]:
    return [tool_id for tool_id, tool in TOOLS.items() if tool.available()[0]]
