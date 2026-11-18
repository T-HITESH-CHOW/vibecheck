"""Persistence for AI security assessments.

Tables live in ``supabase/migrations/20261117000000_ai_security_assessments.sql``.
As with AI jobs, the API reaches these methods only after checking workspace
membership with the caller's JWT; the worker is trusted by construction.
"""

from __future__ import annotations

from typing import Any

from app.db import SupabaseRest
from app.repository import utcnow

ASSESSMENTS = "ai_security_assessments"
ITEMS = "ai_assessment_items"
VALIDATIONS = "ai_assessment_validations"

WRITE_ROLES = ("owner", "admin", "analyst", "developer")

ITEM_COLUMNS = (
    "id,assessment_id,workspace_id,category,kind,classification,verification,title,detail,"
    "confidence,severity,evidence_refs,file_refs,finding_refs,remediation,status,created_at"
)

SUMMARY_COLUMNS = (
    "id,workspace_id,project_id,source_id,title,status,ai_enabled,scope,authorization,"
    "progress,summary,error_message,requested_by,created_at,started_at,finished_at"
)


class AssessmentRepository:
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

    async def status(self, assessment_id: str) -> str | None:
        rows = await self._db.select(
            ASSESSMENTS,
            params={"id": f"eq.{assessment_id}", "select": "status", "limit": "1"},
        )
        return str(rows[0]["status"]) if rows else None

    async def claim(self, worker_id: str, limit: int) -> list[dict[str, Any]]:
        rows = await self._db.rpc(
            "claim_ai_security_assessments", {"p_worker": worker_id, "p_limit": limit}
        )
        if isinstance(rows, dict):
            return [rows]
        return rows or []

    async def cancel_if_open(self, assessment_id: str) -> dict[str, Any] | None:
        for state in ("queued", "awaiting_approval", "running"):
            rows = await self._db.update(
                ASSESSMENTS,
                {"status": "cancelled", "finished_at": utcnow()},
                params={"id": f"eq.{assessment_id}", "status": f"eq.{state}"},
            )
            if isinstance(rows, list) and rows:
                return rows[0]
        return None

    async def approve_validation(self, assessment_id: str, *, approved_by: str) -> dict[str, Any] | None:
        row = await self.get(assessment_id)
        if not row:
            return None
        authorization = dict(row.get("authorization") or {})
        authorization["approved_by"] = approved_by
        authorization["approved_at"] = utcnow()
        authorization["approved"] = True
        await self.update(
            assessment_id,
            {"authorization": authorization, "status": "queued"},
        )
        return await self.get(assessment_id)

    async def source(self, source_id: str) -> dict[str, Any] | None:
        rows = await self._db.select(
            "project_sources",
            params={"id": f"eq.{source_id}", "select": "*", "limit": "1"},
        )
        return rows[0] if rows else None

    async def latest_source(self, project_id: str) -> dict[str, Any] | None:
        rows = await self._db.select(
            "project_sources",
            params={
                "project_id": f"eq.{project_id}",
                "select": "*",
                "order": "created_at.desc",
                "limit": "1",
            },
        )
        return rows[0] if rows else None

    async def project(self, project_id: str) -> dict[str, Any] | None:
        rows = await self._db.select(
            "projects", params={"id": f"eq.{project_id}", "select": "*", "limit": "1"}
        )
        return rows[0] if rows else None

    async def findings(self, project_id: str, limit: int = 200) -> list[dict[str, Any]]:
        return await self._db.select(
            "findings",
            params={
                "project_id": f"eq.{project_id}",
                "select": "id,workspace_id,title,severity,category,rule_id,file_path,status,created_at",
                "order": "created_at.desc",
                "limit": str(max(1, min(limit, 500))),
            },
        )

    async def add_items(
        self, assessment_id: str, workspace_id: str, items: list[dict[str, Any]]
    ) -> int:
        rows = [
            {
                "assessment_id": assessment_id,
                "workspace_id": workspace_id,
                "category": item.get("category"),
                "kind": item.get("kind"),
                "classification": item.get("classification"),
                "verification": item.get("verification"),
                "title": str(item.get("title") or "")[:400],
                "detail": item.get("detail"),
                "confidence": item.get("confidence"),
                "severity": item.get("severity"),
                "evidence_refs": item.get("evidence_refs") or [],
                "file_refs": item.get("file_refs") or [],
                "finding_refs": item.get("finding_refs") or [],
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
                "order": "classification.asc,severity.asc,created_at.asc",
                "limit": "500",
            },
        )

    async def set_item_status(self, item_id: str, status: str) -> dict[str, Any] | None:
        rows = await self._db.update(
            ITEMS, {"status": status}, params={"id": f"eq.{item_id}"}
        )
        if isinstance(rows, list) and rows:
            return rows[0]
        return None

    async def add_validations(
        self, assessment_id: str, workspace_id: str, rows: list[dict[str, Any]]
    ) -> int:
        payload = [
            {
                "assessment_id": assessment_id,
                "workspace_id": workspace_id,
                "method": row.get("method"),
                "url": row.get("url"),
                "status_code": row.get("status"),
                "allowed": row.get("status") is not None,
                "reason": row.get("reason"),
                "result": row,
            }
            for row in rows
            if row.get("url")
        ]
        for start in range(0, len(payload), 50):
            await self._db.insert(VALIDATIONS, payload[start : start + 50])
        return len(payload)

    async def validations(self, assessment_id: str) -> list[dict[str, Any]]:
        return await self._db.select(
            VALIDATIONS,
            params={
                "assessment_id": f"eq.{assessment_id}",
                "select": "id,assessment_id,method,url,status_code,allowed,reason,result,created_at",
                "order": "created_at.asc",
                "limit": "200",
            },
        )


__all__ = [
    "ASSESSMENTS",
    "AssessmentRepository",
    "ITEMS",
    "SUMMARY_COLUMNS",
    "VALIDATIONS",
    "WRITE_ROLES",
]
