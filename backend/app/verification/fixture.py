"""Fully synthetic local SaaS fixture.

The fixture exists so tenant-isolation behaviour can be *executed* rather than
asserted. It has two workspaces, users with different roles, private records
and explicit authorization rules. Nothing here touches a customer system, the
network, or Supabase.

Synthetic results are always labelled as synthetic; they never describe a
customer application.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

FIXTURE_VERSION = "tenant-fixture-v1"


@dataclass
class Session:
    user_id: str | None
    authenticated: bool

    def as_dict(self) -> dict[str, Any]:
        return {"user_id": self.user_id, "authenticated": self.authenticated}


@dataclass
class AccessResult:
    allowed: bool
    reason: str
    rows: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"allowed": self.allowed, "reason": self.reason, "rows": self.rows}


@dataclass
class SyntheticSaaS:
    """Deterministic, in-memory multi-tenant application."""

    workspaces: dict[str, str] = field(
        default_factory=lambda: {"ws-a": "Workspace A", "ws-b": "Workspace B"}
    )
    users: dict[str, str] = field(
        default_factory=lambda: {
            "user-a": "admin-a@fixture.test",
            "user-b": "admin-b@fixture.test",
            "member-a": "member-a@fixture.test",
            "member-b": "member-b@fixture.test",
            "removed-a": "removed-a@fixture.test",
        }
    )
    memberships: dict[tuple[str, str], str] = field(
        default_factory=lambda: {
            ("ws-a", "user-a"): "admin",
            ("ws-b", "user-b"): "admin",
            ("ws-a", "member-a"): "member",
            ("ws-b", "member-b"): "member",
            ("ws-a", "removed-a"): "member",
        }
    )
    records: dict[str, dict[str, Any]] = field(
        default_factory=lambda: {
            "rec-a-1": {"workspace": "ws-a", "label": "Invoice A-1", "private": True},
            "rec-a-2": {"workspace": "ws-a", "label": "Customer note A-2", "private": True},
            "rec-b-1": {"workspace": "ws-b", "label": "Invoice B-1", "private": True},
            "rec-b-2": {"workspace": "ws-b", "label": "Customer note B-2", "private": True},
        }
    )

    # -------------------------------------------------------------- sessions
    def login(self, user_id: str) -> Session:
        return Session(user_id=user_id, authenticated=user_id in self.users)

    def anonymous(self) -> Session:
        return Session(user_id=None, authenticated=False)

    # ---------------------------------------------------------- authorization
    def role_in(self, session: Session, workspace_id: str) -> str | None:
        if not session.authenticated or not session.user_id:
            return None
        return self.memberships.get((workspace_id, session.user_id))

    def read_record(self, session: Session, record_id: str) -> AccessResult:
        record = self.records.get(record_id)
        if record is None:
            return AccessResult(False, "The record does not exist.")

        if not session.authenticated:
            return AccessResult(False, "Anonymous sessions cannot read private records.")

        workspace_id = str(record["workspace"])
        role = self.role_in(session, workspace_id)
        if role is None:
            return AccessResult(False, "The caller is not a member of this workspace.")

        if record.get("private") and role not in ("admin", "member"):
            return AccessResult(False, "The caller's role cannot read private records.")

        return AccessResult(True, "Workspace membership and role allow this read.", [record_id])

    def list_records(self, session: Session, workspace_id: str) -> AccessResult:
        if not session.authenticated or self.role_in(session, workspace_id) is None:
            return AccessResult(False, "The caller is not a member of this workspace.")
        rows = [rid for rid, record in self.records.items() if record["workspace"] == workspace_id]
        return AccessResult(True, "Membership scopes the query to one workspace.", sorted(rows))

    def admin_action(self, session: Session, workspace_id: str) -> AccessResult:
        if not session.authenticated:
            return AccessResult(False, "Anonymous sessions cannot perform admin actions.")
        role = self.role_in(session, workspace_id)
        if role != "admin":
            return AccessResult(False, "Only workspace admins may perform this action.")
        return AccessResult(True, "The caller holds the admin role in this workspace.")

    def remove_member(self, workspace_id: str, user_id: str) -> None:
        self.memberships.pop((workspace_id, user_id), None)

    # --------------------------------------------------------------- metadata
    def as_dict(self) -> dict[str, Any]:
        return {
            "fixture_version": FIXTURE_VERSION,
            "workspaces": self.workspaces,
            "users": list(self.users),
            "records": {rid: record["workspace"] for rid, record in self.records.items()},
            "synthetic": True,
        }
