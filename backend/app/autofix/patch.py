"""Unified-diff parsing, application and validation.

Nothing here talks to a model, a database or GitHub. A proposal is only ever
trusted after `validate_patch` has applied it to the *original* file bytes and
returned a per-check status, so "the model produced code" can never be reported
as "the fix is verified".
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Added lines must not smuggle a credential into a repository.
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("supabase_service", re.compile(r"\bsbp_[A-Za-z0-9]{20,}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("db_url", re.compile(r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^\s\"']+")),
)

# Removing one of these without a replacement is a security regression, not a fix.
PROTECTIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("authentication", re.compile(r"\b(?:authenticate|require_auth|authorize|is_authenticated|login_required)\b", re.I)),
    ("authorization", re.compile(r"\b(?:permission|authoriz|has_role|require_role|can_|is_owner|acl)\b", re.I)),
    ("csrf", re.compile(r"\bcsrf\b", re.I)),
    ("escaping", re.compile(r"\b(?:escape|sanitiz|bleach|htmlspecialchars|textContent)\b", re.I)),
    ("input_validation", re.compile(r"\b(?:validate|validate_|verify_signature|safe_join|realpath|basename)\b", re.I)),
    ("tls_verification", re.compile(r"\b(?:verify\s*=\s*True|rejectUnauthorized|strictSSL)\b", re.I)),
    ("parameterized_sql", re.compile(r"\b(?:parameterized|placeholder|bind_param|stmt\.execute\(\s*\?)\b", re.I)),
    ("rate_limit", re.compile(r"\brate[_ ]?limit", re.I)),
)

CODE_SUFFIXES = {
    ".py": "python",
    ".json": "json",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".js": "javascript",
    ".jsx": "jsx",
    ".sql": "sql",
    ".yml": "yaml",
    ".yaml": "yaml",
}

MAX_PATCH_BYTES = 200_000
MAX_FILES = 8


class PatchError(Exception):
    """The diff is malformed, unsafe or does not apply to the original file."""

    def __init__(self, message: str, code: str = "invalid_patch") -> None:
        super().__init__(message)
        self.message = message
        self.code = code


@dataclass
class Hunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    lines: list[str] = field(default_factory=list)


@dataclass
class FilePatch:
    path: str
    old_path: str
    new_path: str
    hunks: list[Hunk] = field(default_factory=list)

    @property
    def additions(self) -> int:
        return sum(1 for hunk in self.hunks for line in hunk.lines if line.startswith("+"))

    @property
    def deletions(self) -> int:
        return sum(1 for hunk in self.hunks for line in hunk.lines if line.startswith("-"))


_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_FILE_HEADER = re.compile(r"^(?:---|\+\+\+) (.+?)(?:\t.*)?$")


def normalize_path(raw: str) -> str:
    """Reject anything that could escape the repository root."""
    value = raw.strip().strip('"')
    if value.startswith("a/") or value.startswith("b/"):
        value = value[2:]
    if not value or value == "/dev/null":
        raise PatchError("A diff hunk is missing a file path.", "missing_path")
    if value.startswith("/") or value.startswith("\\"):
        raise PatchError(f"Absolute path in patch: {value}", "absolute_path")
    parts = value.replace("\\", "/").split("/")
    if ".." in parts:
        raise PatchError(f"Path traversal in patch: {value}", "path_traversal")
    if any(part == ".git" for part in parts):
        raise PatchError("Patches may not touch .git.", "forbidden_path")
    return value


def parse_unified_diff(diff: str) -> list[FilePatch]:
    """Parse one or more file diffs. Raises PatchError on anything ambiguous."""
    if not diff or not diff.strip():
        raise PatchError("The proposal contains no diff.", "empty")
    if len(diff.encode("utf-8")) > MAX_PATCH_BYTES:
        raise PatchError("The proposal is larger than the patch limit.", "too_large")

    lines = diff.replace("\r\n", "\n").split("\n")
    files: list[FilePatch] = []
    current: FilePatch | None = None
    hunk: Hunk | None = None
    index = 0

    while index < len(lines):
        line = lines[index]

        if line.startswith("diff --git "):
            index += 1
            continue

        if line.startswith("--- "):
            if index + 1 >= len(lines) or not lines[index + 1].startswith("+++ "):
                raise PatchError("A file header is missing its +++ line.", "bad_header")
            old_path = normalize_path(_FILE_HEADER.match(line).group(1) if _FILE_HEADER.match(line) else line[4:])
            new_raw = lines[index + 1][4:]
            new_path = normalize_path(new_raw) if new_raw.strip() != "/dev/null" else old_path
            current = FilePatch(path=new_path, old_path=old_path, new_path=new_path)
            files.append(current)
            hunk = None
            index += 2
            continue

        match = _HUNK.match(line)
        if match:
            if current is None:
                raise PatchError("A hunk appeared before any file header.", "orphan_hunk")
            hunk = Hunk(
                old_start=int(match.group(1)),
                old_count=int(match.group(2) or 1),
                new_start=int(match.group(3)),
                new_count=int(match.group(4) or 1),
            )
            current.hunks.append(hunk)
            index += 1
            continue

        if hunk is not None:
            if line.startswith(("+", "-", " ")):
                hunk.lines.append(line)
            elif line == "":
                # Trailing blank line of the diff, not a context line.
                pass
            elif line.startswith("\\"):
                # "\ No newline at end of file" carries no content change.
                pass
            else:
                raise PatchError(f"Unexpected line inside a hunk: {line[:80]}", "bad_hunk")
        index += 1

    if not files:
        raise PatchError("No file diff was found in the proposal.", "empty")
    if len(files) > MAX_FILES:
        raise PatchError(f"A proposal may touch at most {MAX_FILES} files.", "too_many_files")
    for file in files:
        if not file.hunks:
            raise PatchError(f"{file.path} has no hunks.", "empty_hunk")
    return files


def apply_file_patch(original: str, file: FilePatch) -> str:
    """Apply hunks to *original*, refusing any mismatch (a conflict)."""
    source = original.replace("\r\n", "\n").split("\n")
    output: list[str] = []
    cursor = 0

    for hunk in file.hunks:
        start = hunk.old_start - 1
        if start < cursor:
            raise PatchError(f"{file.path}: hunks overlap or are out of order.", "overlap")
        if start > len(source):
            raise PatchError(f"{file.path}: a hunk starts past the end of the file.", "conflict")

        output.extend(source[cursor:start])
        cursor = start
        removed = 0
        added = 0

        for line in hunk.lines:
            marker, body = line[0], line[1:]
            if marker == " ":
                if cursor >= len(source) or source[cursor] != body:
                    raise PatchError(
                        f"{file.path}:{cursor + 1}: context does not match the pinned file.",
                        "conflict",
                    )
                output.append(source[cursor])
                cursor += 1
                removed += 1
                added += 1
            elif marker == "-":
                if cursor >= len(source) or source[cursor] != body:
                    raise PatchError(
                        f"{file.path}:{cursor + 1}: removed line does not match the pinned file.",
                        "conflict",
                    )
                cursor += 1
                removed += 1
            else:  # "+"
                output.append(body)
                added += 1

        if removed != hunk.old_count or added != hunk.new_count:
            raise PatchError(
                f"{file.path}: hunk counts do not match its body "
                f"(expected -{hunk.old_count}/+{hunk.new_count}, "
                f"saw -{removed}/+{added}).",
                "bad_counts",
            )

    output.extend(source[cursor:])
    return "\n".join(output)


def new_lines(file: FilePatch) -> list[str]:
    return [line[1:] for hunk in file.hunks for line in hunk.lines if line.startswith("+")]


def removed_lines(file: FilePatch) -> list[str]:
    return [line[1:] for hunk in file.hunks for line in hunk.lines if line.startswith("-")]


def find_secrets(files: list[FilePatch]) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    for file in files:
        for line in new_lines(file):
            for name, pattern in SECRET_PATTERNS:
                if pattern.search(line):
                    found.append({"check": "secrets", "file": file.path, "kind": name})
    return found


def weakening_changes(files: list[FilePatch]) -> list[dict[str, str]]:
    """Flag removed protective code that is not reintroduced anywhere in the patch."""
    additions = " ".join(line for file in files for line in new_lines(file))
    findings: list[dict[str, str]] = []
    for file in files:
        for line in removed_lines(file):
            for name, pattern in PROTECTIVE_PATTERNS:
                match = pattern.search(line)
                if not match:
                    continue
                token = match.group(0)
                if token.lower() in additions.lower():
                    continue
                findings.append(
                    {"check": "security_controls", "file": file.path, "control": name, "line": line[:160]}
                )
    return findings


def syntax_check(path: str, content: str) -> tuple[str, str]:
    """(status, detail) for one patched file. Unsupported languages are NOT RUN."""
    suffix = Path(path).suffix.lower()
    language = CODE_SUFFIXES.get(suffix)
    if language is None:
        return "not_run", f"No syntax checker is registered for {suffix or 'this file type'}."
    if language == "python":
        try:
            compile(content, path, "exec")
        except SyntaxError as exc:
            return "failed", f"Python syntax error at line {exc.lineno}: {exc.msg}"
        return "passed", "The patched file compiles."
    if language == "json":
        try:
            json.loads(content)
        except ValueError as exc:
            return "failed", f"Invalid JSON: {exc}"
        return "passed", "The patched file parses as JSON."
    if language in {"typescript", "tsx", "javascript", "jsx"}:
        # No TypeScript compiler is available in this worker; a brace/paren
        # balance check is not a syntax check and is reported as NOT RUN.
        return "not_run", "No JavaScript/TypeScript parser is available in this worker."
    return "not_run", f"No syntax checker is registered for {language}."


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@dataclass
class FileExpectation:
    path: str
    content: str
    sha256: str


@dataclass
class PatchValidation:
    status: str
    checks: list[dict[str, Any]]
    files: list[dict[str, Any]]
    patched: dict[str, str]

    @property
    def failed(self) -> bool:
        return any(check["status"] == "failed" for check in self.checks)

    @property
    def approvable(self) -> bool:
        return not self.failed and bool(self.patched)

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "checks": self.checks,
            "files": self.files,
            "approvable": self.approvable,
            "verified": False,
            "note": (
                "A proposal is never 'verified' here. Validation only shows that the patch "
                "applies to the pinned commit and passes the checks listed; the finding is "
                "re-checked by a new assessment after the change is merged."
            ),
        }


def validate_patch(
    diff: str,
    expectations: list[FileExpectation],
    *,
    allowed_paths: set[str] | None = None,
    scanner_rule: str | None = None,
    rescan: Any | None = None,
) -> PatchValidation:
    """Apply and check a diff against the pinned originals.

    `rescan(content_by_path)` is injected by the service so this module stays
    free of scanner configuration; it returns `{"still_detected": bool,
    "new_findings": int, "tool": str, "detail": str}` or None when unavailable.
    """
    checks: list[dict[str, Any]] = []
    patched: dict[str, str] = {}
    file_rows: list[dict[str, Any]] = []

    try:
        files = parse_unified_diff(diff)
    except PatchError as exc:
        return PatchValidation(
            status="failed",
            checks=[{"check": "diff_parses", "status": "failed", "detail": exc.message}],
            files=[],
            patched={},
        )

    checks.append({"check": "diff_parses", "status": "passed", "detail": f"{len(files)} file diff(s) parsed."})

    known = {item.path: item for item in expectations}
    problems: list[str] = []
    for file in files:
        expectation = known.get(file.path)
        if expectation is None:
            problems.append(f"{file.path} is not part of the assessed source.")
        elif allowed_paths is not None and file.path not in allowed_paths:
            problems.append(f"{file.path} may not be modified by this proposal.")
    if problems:
        checks.append({"check": "files_scope", "status": "failed", "detail": "; ".join(problems)})
        return PatchValidation(status="failed", checks=checks, files=[], patched={})
    checks.append(
        {
            "check": "files_scope",
            "status": "passed",
            "detail": f"Every changed file belongs to the assessed source ({len(files)}).",
        }
    )

    integrity_ok = True
    for file in files:
        expectation = known[file.path]
        actual = sha256_text(expectation.content)
        if actual != expectation.sha256:
            integrity_ok = False
            checks.append(
                {
                    "check": "source_match",
                    "status": "failed",
                    "detail": f"{file.path} no longer matches the pinned commit.",
                }
            )
    if integrity_ok:
        checks.append(
            {
                "check": "source_match",
                "status": "passed",
                "detail": "Every patched file matches the content fetched from the pinned commit.",
            }
        )

    try:
        for file in files:
            patched[file.path] = apply_file_patch(known[file.path].content, file)
    except PatchError as exc:
        checks.append({"check": "context_match", "status": "failed", "detail": exc.message})
        return PatchValidation(status="failed", checks=checks, files=[], patched={})

    checks.append(
        {
            "check": "context_match",
            "status": "passed",
            "detail": "Every hunk applied cleanly; no conflicting modification was detected.",
        }
    )

    syntax_failures: list[str] = []
    syntax_not_run: list[str] = []
    for path, content in patched.items():
        status, detail = syntax_check(path, content)
        if status == "failed":
            syntax_failures.append(f"{path}: {detail}")
        elif status == "not_run":
            syntax_not_run.append(f"{path}: {detail}")
    if syntax_failures:
        checks.append({"check": "syntax", "status": "failed", "detail": "; ".join(syntax_failures)})
    elif syntax_not_run:
        checks.append({"check": "syntax", "status": "not_run", "detail": "; ".join(syntax_not_run)})
    else:
        checks.append({"check": "syntax", "status": "passed", "detail": "Every patched file parses."})

    secrets = find_secrets(files)
    if secrets:
        checks.append(
            {
                "check": "secrets",
                "status": "failed",
                "detail": "The patch adds what looks like a credential: "
                + ", ".join(f"{item['kind']} in {item['file']}" for item in secrets),
            }
        )
    else:
        checks.append({"check": "secrets", "status": "passed", "detail": "No credential pattern was added."})

    weakening = weakening_changes(files)
    if weakening:
        checks.append(
            {
                "check": "security_controls",
                "status": "failed",
                "detail": "The patch removes protective code without replacing it: "
                + ", ".join(f"{item['control']} in {item['file']}" for item in weakening),
            }
        )
    else:
        checks.append(
            {
                "check": "security_controls",
                "status": "passed",
                "detail": "No authentication, authorization or validation code was removed.",
            }
        )

    if rescan is not None:
        try:
            outcome = rescan(patched)
        except Exception as exc:  # noqa: BLE001 - a rescan failure must be visible
            outcome = None
            checks.append(
                {
                    "check": "finding_rescan",
                    "status": "not_run",
                    "detail": f"The scanner could not run on the patched file: {type(exc).__name__}.",
                }
            )
        if outcome:
            checks.append(
                {
                    "check": "finding_rescan",
                    "status": "passed" if not outcome.get("still_detected") else "failed",
                    "detail": outcome.get("detail", ""),
                }
            )
            checks.append(
                {
                    "check": "new_findings",
                    "status": "passed" if not outcome.get("new_findings") else "failed",
                    "detail": (
                        "The patched file introduced no new scanner finding."
                        if not outcome.get("new_findings")
                        else f"{outcome['new_findings']} new scanner finding(s) appear in the patched file."
                    ),
                }
            )
    else:
        checks.append(
            {
                "check": "finding_rescan",
                "status": "not_run",
                "detail": "The scanner registry is not available in this worker.",
            }
        )

    checks.append(
        {
            "check": "unit_tests",
            "status": "not_run",
            "detail": "Repository tests are never executed by VibeCheck; the CI run on the pull request is the test signal.",
        }
    )

    for file in files:
        file_rows.append(
            {
                "path": file.path,
                "additions": file.additions,
                "deletions": file.deletions,
                "diff": render_file_diff(file),
            }
        )

    return PatchValidation(
        status="failed" if any(check["status"] == "failed" for check in checks) else "passed",
        checks=checks,
        files=file_rows,
        patched=patched,
    )


def render_file_diff(file: FilePatch) -> str:
    header = f"--- a/{file.old_path}\n+++ b/{file.new_path}\n"
    body = []
    for hunk in file.hunks:
        body.append(
            f"@@ -{hunk.old_start},{hunk.old_count} +{hunk.new_start},{hunk.new_count} @@"
        )
        body.extend(hunk.lines)
    return header + "\n".join(body)


__all__ = [
    "FileExpectation",
    "FilePatch",
    "Hunk",
    "PatchError",
    "PatchValidation",
    "apply_file_patch",
    "find_secrets",
    "normalize_path",
    "parse_unified_diff",
    "render_file_diff",
    "sha256_text",
    "syntax_check",
    "validate_patch",
    "weakening_changes",
]
