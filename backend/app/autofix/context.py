"""Finding context assembly for AutoFix and reasoning.

The context is built from stored rows plus the *pinned* source snapshot: either a
repository file read through the workspace's GitHub App installation at an exact
commit SHA, or a file extracted from the stored ZIP archive whose sha256 is
recorded. Nothing is assumed about the default branch.
"""

from __future__ import annotations

import io
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.autofix.patch import SECRET_PATTERNS, FileExpectation, sha256_text

MAX_FILE_BYTES = 120_000
MAX_TOTAL_BYTES = 240_000
MAX_RELATED_FILES = 3

_IMPORT_PATTERNS = (
    re.compile(r"^\s*from\s+([A-Za-z0-9_\.]+)\s+import\s", re.M),
    re.compile(r"^\s*import\s+([A-Za-z0-9_\.]+)", re.M),
    re.compile(r"""require\(\s*['"](\.{1,2}/[^'"]+)['"]\s*\)"""),
    re.compile(r"""^\s*import\s+.*?from\s+['"](\.{1,2}/[^'"]+)['"]""", re.M),
)


class ContextUnavailable(Exception):
    """The finding cannot be fixed safely with the data that exists."""

    def __init__(self, message: str, reason: str = "insufficient_evidence") -> None:
        super().__init__(message)
        self.message = message
        self.reason = reason


@dataclass
class RepositoryRef:
    owner: str
    repo: str
    commit_sha: str
    ref: str | None
    source_id: str
    kind: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "owner": self.owner,
            "repo": self.repo,
            "commit_sha": self.commit_sha,
            "ref": self.ref,
            "source_id": self.source_id,
            "kind": self.kind,
        }


@dataclass
class FindingContext:
    finding: dict[str, Any]
    evidence: list[dict[str, Any]]
    project: dict[str, Any]
    source: dict[str, Any] | None
    repository: RepositoryRef | None
    files: list[FileExpectation]
    limitations: list[str] = field(default_factory=list)
    related_paths: list[str] = field(default_factory=list)
    redactions: int = 0

    @property
    def finding_id(self) -> str:
        return str(self.finding.get("id"))

    @property
    def pinned(self) -> str:
        """The exact revision this context was read at."""
        if self.repository:
            return self.repository.commit_sha
        return str((self.source or {}).get("sha256") or "")

    def as_prompt_payload(self) -> dict[str, Any]:
        """Only what the model needs: no tokens, no workspace ids, no PII."""
        finding = self.finding
        return {
            "finding": {
                "title": finding.get("title"),
                "description": finding.get("description"),
                "severity": finding.get("severity"),
                "confidence": finding.get("confidence"),
                "scanner": finding.get("scanner"),
                "rule_id": finding.get("rule_id"),
                "file_path": finding.get("file_path"),
                "line_start": finding.get("line_start"),
                "line_end": finding.get("line_end"),
                "category": finding.get("category"),
                "remediation": finding.get("remediation"),
            },
            "evidence": [
                {
                    "id": row.get("id"),
                    "kind": row.get("kind"),
                    "file_path": row.get("file_path"),
                    "line_start": row.get("line_start"),
                    "snippet": (row.get("snippet") or "")[:1200],
                }
                for row in self.evidence[:10]
            ],
            "files": [
                {
                    "path": item.path,
                    "content": redact_code(item.content)[:MAX_FILE_BYTES],
                }
                for item in self.files
            ],
            "pinned_revision": self.pinned,
            "limitations": self.limitations,
        }


def redact_code(content: str) -> str:
    """Replace credential-looking literals inside code before it leaves the worker."""
    lines: list[str] = []
    for line in content.splitlines():
        match = next(
            (pattern.search(line) for _, pattern in SECRET_PATTERNS if pattern.search(line)),
            None,
        )
        if match:
            lines.append(line.replace(match.group(0), "…redacted…"))
        else:
            lines.append(line)
    return "\n".join(lines)


def extract_related_paths(path: str, content: str) -> list[str]:
    """Relative import targets that plausibly live next to the file. No guessing by name."""
    base = Path(path.replace("\\", "/")).parent
    suffix = Path(path).suffix.lower()
    found: list[str] = []
    for pattern in _IMPORT_PATTERNS:
        for match in pattern.finditer(content):
            target = match.group(1).strip()
            if suffix == ".py" and target.startswith("."):
                # Python relative import: the dots select the package, not a path segment.
                module = target.lstrip(".").replace(".", "/")
                stem = f"{base.as_posix()}/{module}" if module else base.as_posix()
                candidates = [f"{stem}.py", f"{stem}/__init__.py"]
            elif target.startswith("."):
                candidate = (base / target).as_posix()
                candidates = [
                    candidate,
                    f"{candidate}{suffix}",
                    f"{candidate}.ts",
                    f"{candidate}.tsx",
                    f"{candidate}.js",
                    f"{candidate}/__init__.py",
                    f"{candidate}/index.ts",
                ]
            elif suffix == ".py":
                candidates = [f"{target.replace('.', '/')}.py", f"{target.replace('.', '/')}/__init__.py"]
            else:
                # Bare package names are dependencies, not files in this repository.
                continue
            for item in candidates:
                normalized = str(Path(item).as_posix())
                if normalized.startswith("../") or normalized.startswith("/"):
                    continue
                if normalized and normalized not in found:
                    found.append(normalized)
    return found[:MAX_RELATED_FILES]


def repository_from_source(source: dict[str, Any] | None) -> RepositoryRef | None:
    if not source:
        return None
    if source.get("kind") != "github":
        return None
    metadata = source.get("metadata") if isinstance(source.get("metadata"), dict) else {}
    owner = str(metadata.get("owner") or "")
    repo = str(metadata.get("repo") or "")
    commit_sha = str(metadata.get("commit_sha") or source.get("commit_sha") or "")
    ref = metadata.get("ref") or source.get("branch")

    if (not owner or not repo) and source.get("label"):
        label = str(source["label"])
        repository = label.split("@", 1)[0]
        if "/" in repository:
            owner, repo = repository.split("/", 1)
        if not ref and "@" in label:
            ref = label.split("@", 1)[1]
    if not owner or not repo:
        return None
    return RepositoryRef(
        owner=owner,
        repo=repo,
        commit_sha=commit_sha,
        ref=str(ref) if ref else None,
        source_id=str(source.get("id")),
        kind="github",
    )


def file_from_archive(data: bytes, path: str) -> str | None:
    """Read one file from a stored ZIP; archives published by GitHub have a root folder."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = [info.filename for info in archive.infolist() if not info.is_dir()]
            if path in names:
                return archive.read(path).decode("utf-8", errors="replace")
            matches = [name for name in names if name.endswith("/" + path)]
            if len(matches) == 1:
                return archive.read(matches[0]).decode("utf-8", errors="replace")
    except (zipfile.BadZipFile, KeyError, OSError):
        return None
    return None


def archive_paths(data: bytes, limit: int = 4000) -> list[str]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return [info.filename for info in archive.infolist() if not info.is_dir()][:limit]
    except (zipfile.BadZipFile, OSError):
        return []


def eligibility_reason(
    finding: dict[str, Any],
    evidence: list[dict[str, Any]],
    source: dict[str, Any] | None,
) -> tuple[bool, str]:
    """Whether the Fix Now control may be enabled, and why not when it may not."""
    if not finding.get("file_path"):
        return (
            False,
            "This finding has no source location (URL and configuration findings are not "
            "code-fixable). Review the evidence and remediate the deployment instead.",
        )
    if not evidence and not finding.get("redacted_evidence"):
        return (
            False,
            "No scanner evidence is stored for this finding, so a patch cannot be grounded. "
            "Re-run the assessment to produce evidence first.",
        )
    if not source:
        return (
            False,
            "The project has no stored source snapshot, so there is no pinned revision to "
            "patch. Import the repository or upload a ZIP, then assess it.",
        )
    if source.get("kind") not in {"github", "zip"}:
        return (
            False,
            "The only stored source is a URL assessment; it contains no code to modify.",
        )
    return True, ""


async def gather_context(
    db: Any,
    github_app: Any,
    finding: dict[str, Any],
    *,
    evidence: list[dict[str, Any]] | None = None,
    project: dict[str, Any] | None = None,
    source: dict[str, Any] | None = None,
) -> FindingContext:
    """Assemble the pinned context. `db` is a SupabaseRest bound to the caller's JWT."""
    evidence_rows = evidence
    if evidence_rows is None:
        evidence_rows = await db.select(
            "finding_evidence",
            params={"finding_id": f"eq.{finding['id']}", "select": "*", "limit": "20"},
        )

    project_row = project or (
        await db.select(
            "projects",
            params={"id": f"eq.{finding['project_id']}", "select": "*", "limit": "1"},
        )
    )[0]

    sources = await db.select(
        "project_sources",
        params={
            "project_id": f"eq.{finding['project_id']}",
            "select": "*",
            "order": "created_at.desc",
            "limit": "20",
        },
    )
    source_row = source
    if source_row is None:
        preferred = finding.get("source_id")
        source_row = next((row for row in sources if row.get("id") == preferred), None)
        if source_row is None:
            source_row = next((row for row in sources if row.get("kind") in {"github", "zip"}), None)

    ok, reason = eligibility_reason(finding, evidence_rows or [], source_row)
    if not ok:
        raise ContextUnavailable(reason, "not_fixable" if not finding.get("file_path") else "insufficient_evidence")

    limitations: list[str] = []
    repository = repository_from_source(source_row)
    files: list[FileExpectation] = []
    related: list[str] = []
    redactions = 0

    path = str(finding["file_path"])
    content: str | None = None

    if repository is not None:
        if not github_app or not getattr(github_app, "configured", False):
            raise ContextUnavailable(
                "The GitHub App is not configured on this deployment, so the file at the pinned "
                "commit cannot be read.",
                "github_unconfigured",
            )
        if not repository.commit_sha:
            raise ContextUnavailable(
                "The imported source does not record a commit SHA. Re-import the repository so "
                "the analysis can be pinned to an exact revision.",
                "unpinned_repository",
            )
        try:
            payload = await github_app.get_file(repository.owner, repository.repo, path, repository.commit_sha)
        except Exception as exc:  # noqa: BLE001 - surfaced as a limitation
            raise ContextUnavailable(
                f"GitHub could not return {path} at {repository.commit_sha[:12]}: {exc}",
                "source_unreadable",
            ) from exc
        content = payload.get("content")
        if content is None:
            raise ContextUnavailable(f"{path} does not exist at the pinned commit.", "source_missing")
    else:
        from app.storage import read_source

        try:
            data = read_source(str(source_row.get("storage_path") or ""))
        except Exception as exc:  # noqa: BLE001
            raise ContextUnavailable(
                f"The stored source archive could not be read: {exc}", "source_missing"
            ) from exc
        content = file_from_archive(data, path)
        if content is None:
            raise ContextUnavailable(f"{path} is not present in the stored archive.", "source_missing")
        limitations.append(
            "The ZIP source is pinned by archive sha256, not by a repository commit."
        )

    if len(content.encode("utf-8")) > MAX_FILE_BYTES:
        raise ContextUnavailable(
            f"{path} is larger than the {MAX_FILE_BYTES} byte context limit.", "file_too_large"
        )

    redacted = redact_code(content)
    redactions += sum(1 for a, b in zip(content.splitlines(), redacted.splitlines()) if a != b)
    files.append(FileExpectation(path=path, content=content, sha256=sha256_text(content)))

    total = len(content.encode("utf-8"))
    for candidate in extract_related_paths(path, content):
        if total >= MAX_TOTAL_BYTES:
            break
        try:
            if repository is not None:
                payload = await github_app.get_file(
                    repository.owner, repository.repo, candidate, repository.commit_sha
                )
                extra = payload.get("content")
            else:
                extra = file_from_archive(data, candidate)
        except Exception:  # noqa: BLE001 - an unreadable import is a limitation, not a failure
            continue
        if not extra:
            continue
        encoded = extra.encode("utf-8")
        if len(encoded) > MAX_FILE_BYTES:
            continue
        files.append(FileExpectation(path=candidate, content=extra, sha256=sha256_text(extra)))
        related.append(candidate)
        total += len(encoded)

    if finding.get("confidence") == "low":
        limitations.append(
            "The scanner confidence for this finding is low; the proposal must be reviewed as a hypothesis."
        )
    if repository is None:
        limitations.append("No pull request can be opened from a ZIP source; only a reviewed patch is produced.")

    return FindingContext(
        finding=finding,
        evidence=list(evidence_rows or []),
        project=project_row,
        source=source_row,
        repository=repository,
        files=files,
        limitations=limitations,
        related_paths=related,
        redactions=redactions,
    )


__all__ = [
    "ContextUnavailable",
    "FindingContext",
    "RepositoryRef",
    "archive_paths",
    "eligibility_reason",
    "extract_related_paths",
    "file_from_archive",
    "gather_context",
    "redact_code",
    "repository_from_source",
]
