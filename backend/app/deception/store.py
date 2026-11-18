"""Persistence for AI Deception Security assessments.

Tables live in ``supabase/migrations/20261118000000_ai_deception_security.sql``.
As with the other AI stores, the API only reaches these methods after checking
workspace membership with the caller's own JWT; the repository's service-role
client never determines who is allowed to ask.
"""

from __future__ import annotations

from typing import Any

from app.db import SupabaseRest
from app.repository import utcnow

ASSESSMENTS = "deception_assessments"
ITEMS = "deception_items"
SESSIONS = "deception_ai_sessions"

WRITE_ROLES = ("owner", "admin", "analyst", "developer")

SUMMARY_COLUMNS = (
    "id,workspace_id,project_id,title,status,environment,scope,authorization,coverage,"
    "requested_by,error_message,created_at,started_at,finished_at"
)

ITEM_COLUMNS = (
    "id,assessment_id,workspace_id,origin,category,kind,classification,verification,"
    "title,detail,confidence,severity,evidence_refs,remediation,status,created_at"
)

SESSION_COLUMNS = (
    "id,assessment_id,workspace_id,task,status,provider,model,latency_ms,prompt_tokens,"
    "completion_tokens,summary,detail,labels,unsupported_refs,routing,attempts,created_at"
)


class DeceptionRepository:
    def __init__(self, db: SupabaseRest | None = None) -> None:
        self._db = db or SupabaseRest(service=True)

    async def create(self, values: dict[str, Any]) -> dict[str, Any]:
        rows = await self._db.insert(ASSESSMENTS, values)
        return rows[0] if isinstance(rows, list) else rows

    async def get(self, assessment_id: str) -> dict[str, Any] | None:
        rows = await self._db.select(
            ASSESSMENTS, params={"id": f"eq.{assessment_id}", "select": "*", "limit": "1"}
        )
        return rows[0] if rows else None

    async def list_workspace(self, workspace_id: str, limit: int = 20) -> list[dict[str, Any]]:
        return await self._db.select(
            ASSESSMENTS,
            params={
                "workspace_id": f"eq.{workspace_id}",
                "select": SUMMARY_COLUMNS,
                "order": "created_at.desc",
                "limit": str(max(1, min(limit, 100))),
            },
        )

    async def update(self, assessment_id: str, values: dict[str, Any]) -> None:
        await self._db.update(ASSESSMENTS, values, params={"id": f"eq.{assessment_id}"})

    async def add_items(
        self,
        assessment_id: str,
        workspace_id: str,
        items: list[dict[str, Any]],
        *,
        origin: str,
    ) -> int:
        rows = [
            {
                "assessment_id": assessment_id,
                "workspace_id": workspace_id,
                "origin": origin,
                "category": item.get("category"),
                "kind": item.get("kind"),
                "classification": item.get("classification") or "needs_human_verification",
                "verification": item.get("verification"),
                "title": str(item.get("title") or "")[:400],
                "detail": item.get("detail"),
                "confidence": item.get("confidence"),
                "severity": item.get("severity"),
                "evidence_refs": item.get("evidence_refs") or [],
                "remediation": item.get("remediation"),
                "status": "open",
            }
            for item in items
            if item.get("title")
        ]
        for start in range(0, len(rows), 50):
            await self._db.insert(ITEMS, rows[start : start + 50])
        return len(rows)

    async def items(self, assessment_id: str) -> list[dict[str, Any]]:
        return await self._db.select(
            ITEMS,
            params={
                "assessment_id": f"eq.{assessment_id}",
                "select": ITEM_COLUMNS,
                "order": "origin.asc,severity.asc,created_at.asc",
                "limit": "500",
            },
        )

    async def set_item_status(self, item_id: str, status: str) -> dict[str, Any] | None:
        rows = await self._db.update(ITEMS, {"status": status}, params={"id": f"eq.{item_id}"})
        if isinstance(rows, list) and rows:
            return rows[0]
        return None

    async def add_sessions(
        self, assessment_id: str, workspace_id: str, sessions: list[dict[str, Any]]
    ) -> int:
        rows = [
            {
                "assessment_id": assessment_id,
                "workspace_id": workspace_id,
                "task": session.get("task"),
                "status": session.get("status"),
                "provider": session.get("provider"),
                "model": session.get("model"),
                "latency_ms": session.get("latency_ms"),
                "prompt_tokens": (session.get("usage") or {}).get("prompt_tokens"),
                "completion_tokens": (session.get("usage") or {}).get("completion_tokens"),
                "summary": session.get("summary"),
                "detail": session.get("detail"),
                "labels": session.get("labels") or [],
                "unsupported_refs": session.get("unsupported_refs") or [],
                "routing": session.get("routing"),
                "attempts": session.get("attempts") or [],
            }
            for session in sessions
            if session.get("task")
        ]
        for start in range(0, len(rows), 20):
            await self._db.insert(SESSIONS, rows[start : start + 20])
        return len(rows)

    async def sessions(self, assessment_id: str) -> list[dict[str, Any]]:
        return await self._db.select(
            SESSIONS,
            params={
                "assessment_id": f"eq.{assessment_id}",
                "select": SESSION_COLUMNS,
                "order": "created_at.asc",
                "limit": "50",
            },
        )

    async def cancel_if_open(self, assessment_id: str) -> dict[str, Any] | None:
        rows = await self._db.update(
            ASSESSMENTS,
            {"status": "cancelled", "finished_at": utcnow()},
            params={"id": f"eq.{assessment_id}", "status": "eq.analysing"},
        )
        if isinstance(rows, list) and rows:
            return rows[0]
        return None


__all__ = [
    "ASSESSMENTS",
    "DeceptionRepository",
    "ITEMS",
    "SESSIONS",
    "SESSION_COLUMNS",
    "SUMMARY_COLUMNS",
    "WRITE_ROLES",
]
