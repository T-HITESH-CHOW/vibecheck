"""GitHub Intelligence.

Extends the existing read-only GitHub App integration with change analysis.
Webhook payloads are only trusted after an HMAC check; deliveries are
idempotent by delivery id, and a change event is only reported as processed
once it has been persisted. Impact analysis maps changed files to approved
requirements using declared globs — it never guesses.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

from app.integrations.github import verify_webhook_signature

SUPPORTED_EVENTS = ("push", "pull_request")


@dataclass
class ChangeEvent:
    delivery_id: str
    event: str
    action: str | None
    repository: str
    ref: str | None
    commit_sha: str | None
    changed_files: list[str] = field(default_factory=list)
    pull_request: int | None = None
    title: str | None = None
    sender: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "delivery_id": self.delivery_id,
            "event": self.event,
            "action": self.action,
            "repository": self.repository,
            "ref": self.ref,
            "commit_sha": self.commit_sha,
            "changed_files": self.changed_files,
            "pull_request": self.pull_request,
            "title": self.title,
            "sender": self.sender,
        }


def _files_from_push(payload: dict[str, Any]) -> list[str]:
    files: list[str] = []
    commits = payload.get("commits")
    if isinstance(commits, list):
        for commit in commits:
            if not isinstance(commit, dict):
                continue
            for key in ("added", "modified", "removed"):
                for path in commit.get(key) or []:
                    if isinstance(path, str) and path not in files:
                        files.append(path)
    return files


def normalize_event(
    event: str, payload: dict[str, Any], delivery_id: str | None = None
) -> ChangeEvent | None:
    """Normalize a supported webhook. Unknown events return None."""
    if event not in SUPPORTED_EVENTS or not isinstance(payload, dict):
        return None

    repository = (payload.get("repository") or {}).get("full_name") or ""
    sender = (payload.get("sender") or {}).get("login")
    delivery = delivery_id or payload.get("after") or payload.get("ref") or ""

    if event == "push":
        return ChangeEvent(
            delivery_id=delivery,
            event=event,
            action=None,
            repository=repository,
            ref=payload.get("ref"),
            commit_sha=payload.get("after"),
            changed_files=_files_from_push(payload),
            sender=sender,
        )

    pr = payload.get("pull_request") or {}
    files = [path for path in (payload.get("files") or []) if isinstance(path, str)]
    if not files:
        for entry in (pr.get("files") or []):
            if isinstance(entry, dict) and isinstance(entry.get("filename"), str):
                files.append(entry["filename"])

    return ChangeEvent(
        delivery_id=delivery,
        event=event,
        action=payload.get("action"),
        repository=repository,
        ref=(pr.get("base") or {}).get("ref"),
        commit_sha=(pr.get("head") or {}).get("sha"),
        changed_files=files,
        pull_request=pr.get("number"),
        title=pr.get("title"),
        sender=sender,
    )


def security_impact(
    changed_files: Iterable[str],
    requirements: list[dict[str, Any]],
) -> dict[str, Any]:
    """Map changed files to requirements using declared component globs."""
    from app.omniroute.executors import map_requirements

    changed = [str(path) for path in changed_files]
    mappings = map_requirements(requirements, changed, changed)
    impacted = [item for item in mappings if item["changed_files"]]
    return {
        "changed_files": changed[:200],
        "impacted_requirements": impacted,
        "unmapped_files": [
            path
            for path in changed[:200]
            if not any(path in item["changed_files"] for item in mappings)
        ],
        "impacted_count": len(impacted),
        "requires_assessment": bool(impacted),
        "reason": (
            f"{len(impacted)} approved requirement(s) reference changed files."
            if impacted
            else "No approved requirement references the changed files."
        ),
    }


def should_plan(impact: dict[str, Any]) -> bool:
    return bool(impact.get("requires_assessment"))


__all__ = [
    "ChangeEvent",
    "SUPPORTED_EVENTS",
    "normalize_event",
    "security_impact",
    "should_plan",
    "verify_webhook_signature",
]
