"""Framework adapter engine.

Adapters identify a framework from file names and manifest text only. They do
not execute project code. An adapter reports the checks it genuinely supports
and lists what it does not — detection alone is never reported as full support.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

SUPPORTED_FRAMEWORKS = ("nextjs", "react", "node", "fastapi", "django")

MANIFEST_FILES = (
    "package.json",
    "next.config.js",
    "next.config.mjs",
    "next.config.ts",
    "requirements.txt",
    "pyproject.toml",
    "manage.py",
    "app/main.py",
    "main.py",
)


@dataclass
class FrameworkProfile:
    id: str
    name: str
    version: str | None
    confidence: str
    config_files: list[str] = field(default_factory=list)
    supported_checks: list[str] = field(default_factory=list)
    unsupported: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "confidence": self.confidence,
            "config_files": self.config_files,
            "supported_checks": self.supported_checks,
            "unsupported": self.unsupported,
            "evidence": self.evidence,
        }


def _basenames(files: Iterable[str]) -> list[str]:
    names = []
    for path in files:
        cleaned = str(path).replace("\\", "/")
        names.append(cleaned.rsplit("/", 1)[-1])
    return names


def _any_name(files: Iterable[str], pattern: str) -> list[str]:
    cleaned = [str(path).replace("\\", "/") for path in files]
    return [path for path in cleaned if re.search(pattern, path.rsplit("/", 1)[-1])]


def _package_version(manifest: str, package: str) -> str | None:
    try:
        parsed = json.loads(manifest)
    except (ValueError, TypeError):
        return None
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        block = parsed.get(section) if isinstance(parsed, dict) else None
        if isinstance(block, dict) and package in block:
            return str(block[package])
    return None


def _requirement_version(manifest: str, package: str) -> str | None:
    pattern = re.compile(rf"^{re.escape(package)}\s*[=<>!~]=?\s*([0-9][^\s,;]*)", re.MULTILINE | re.IGNORECASE)
    match = pattern.search(manifest or "")
    return match.group(1) if match else None


def detect(
    files: Iterable[str],
    manifests: dict[str, str] | None = None,
) -> list[FrameworkProfile]:
    """Detect frameworks from a file list and optional manifest contents."""
    file_list = [str(item).replace("\\", "/") for item in files]
    manifests = manifests or {}
    names = set(_basenames(file_list))
    profiles: list[FrameworkProfile] = []

    package_manifest = manifests.get("package.json", "")

    has_next_config = any(name.startswith("next.config.") for name in names)
    next_version = _package_version(package_manifest, "next")
    if has_next_config or next_version:
        profiles.append(
            FrameworkProfile(
                id="nextjs",
                name="Next.js",
                version=next_version,
                confidence="high" if has_next_config and next_version else "medium",
                config_files=_any_name(file_list, r"^next\.config\.(js|mjs|ts)$"),
                supported_checks=[
                    "static_checks",
                    "native_secrets",
                    "semgrep",
                    "gitleaks",
                    "osv",
                    "http_headers",
                ],
                unsupported=[
                    "Server-component data access is reviewed statically; behaviour at runtime is not proven.",
                    "Middleware execution order is not simulated.",
                ],
                evidence=["package.json declares next" if next_version else "next.config present"],
            )
        )

    react_version = _package_version(package_manifest, "react")
    if react_version and not next_version:
        profiles.append(
            FrameworkProfile(
                id="react",
                name="React",
                version=react_version,
                confidence="high",
                config_files=[],
                supported_checks=["static_checks", "native_secrets", "semgrep", "gitleaks", "osv"],
                unsupported=[
                    "Client-side authorization cannot be verified from source alone.",
                ],
                evidence=["package.json declares react"],
            )
        )

    if package_manifest and not next_version and not react_version:
        profiles.append(
            FrameworkProfile(
                id="node",
                name="Node.js",
                version=None,
                confidence="medium",
                config_files=_any_name(file_list, r"^package\.json$"),
                supported_checks=["static_checks", "native_secrets", "semgrep", "gitleaks", "osv"],
                unsupported=["Framework could not be identified from the manifest."],
                evidence=["package.json present without a recognised framework"],
            )
        )

    python_text = "\n".join(
        manifests.get(name, "")
        for name in ("requirements.txt", "pyproject.toml", "main.py", "app/main.py")
    )
    has_django = "manage.py" in names or re.search(r"\bdjango\b", python_text, re.IGNORECASE)
    has_fastapi = re.search(r"\bfastapi\b", python_text, re.IGNORECASE) or any(
        name in names for name in ("main.py", "app/main.py")
    )

    if has_fastapi and not has_django:
        profiles.append(
            FrameworkProfile(
                id="fastapi",
                name="FastAPI",
                version=_requirement_version(manifests.get("requirements.txt", ""), "fastapi"),
                confidence="high" if re.search(r"\bfastapi\b", python_text, re.IGNORECASE) else "low",
                config_files=[name for name in ("main.py", "app/main.py") if name in names],
                supported_checks=[
                    "static_checks",
                    "native_secrets",
                    "semgrep",
                    "gitleaks",
                    "osv",
                    "http_headers",
                ],
                unsupported=[
                    "Dependency-injection authorization rules are read statically; route behaviour is not executed.",
                ],
                evidence=["FastAPI declared or conventional entrypoint present"],
            )
        )

    if has_django:
        profiles.append(
            FrameworkProfile(
                id="django",
                name="Django",
                version=_requirement_version(manifests.get("requirements.txt", ""), "django"),
                confidence="high",
                config_files=["manage.py"],
                supported_checks=["static_checks", "native_secrets", "semgrep", "gitleaks", "osv"],
                unsupported=[
                    "Django permission classes are reviewed statically; middleware is not executed.",
                ],
                evidence=["manage.py present"],
            )
        )

    return profiles


def detect_from_tree(root: str | Path, *, max_files: int = 8000) -> list[FrameworkProfile]:
    """Detect from a real directory, reading only known manifest files."""
    base = Path(root)
    if not base.is_dir():
        return []

    files: list[str] = []
    manifests: dict[str, str] = {}
    for path in base.rglob("*"):
        if len(files) >= max_files:
            break
        if not path.is_file():
            continue
        try:
            relative = path.relative_to(base).as_posix()
        except ValueError:
            continue
        files.append(relative)
        if relative in MANIFEST_FILES and path.stat().st_size < 512_000:
            try:
                manifests[relative] = path.read_text("utf-8", errors="replace")
            except OSError:
                continue

    return detect(files, manifests)
