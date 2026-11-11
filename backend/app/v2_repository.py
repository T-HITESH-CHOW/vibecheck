"""Persistence for V2 entities.

Writes use the service role only after the calling service has verified the
caller's workspace membership with the caller's own JWT. Reads for the console
can also go directly through PostgREST under RLS.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.db import SupabaseRest


def utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class V2Repository:
    def __init__(self, db: SupabaseRest | None = None) -> None:
        self._db = db or SupabaseRest(service=True)

    async def _one(self, table: str, params: dict[str, str], select: str = "*") -> dict[str, Any] | None:
        rows = await self._db.select(table, params={**params, "select": select, "limit": "1"})
        return rows[0] if rows else None

    # ------------------------------------------------------------- projects
    async def get_project(self, project_id: str) -> dict[str, Any] | None:
        return await self._one("projects", {"id": f"eq.{project_id}"})

    async def project_by_repository(self, full_name: str) -> dict[str, Any] | None:
        rows = await self._db.select(
            "projects",
            params={
                "repository_url": f"ilike.%{full_name}%",
                "select": "*",
                "limit": "1",
            },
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

    async def latest_scan(self, project_id: str) -> dict[str, Any] | None:
        rows = await self._db.select(
            "scans",
            params={
                "project_id": f"eq.{project_id}",
                "select": "id,coverage",
                "order": "created_at.desc",
                "limit": "1",
            },
        )
        return rows[0] if rows else None

    # ------------------------------------------------------------ contracts
    async def create_contract(self, values: dict[str, Any]) -> dict[str, Any]:
        rows = await self._db.insert("security_contracts", values)
        return rows[0] if isinstance(rows, list) else rows

    async def update_contract(self, contract_id: str, values: dict[str, Any]) -> dict[str, Any] | None:
        rows = await self._db.update("security_contracts", values, params={"id": f"eq.{contract_id}"})
        return rows[0] if isinstance(rows, list) and rows else None

    async def get_contract(self, contract_id: str) -> dict[str, Any] | None:
        return await self._one("security_contracts", {"id": f"eq.{contract_id}"})

    async def list_contracts(self, workspace_id: str) -> list[dict[str, Any]]:
        return await self._db.select(
            "security_contracts",
            params={
                "workspace_id": f"eq.{workspace_id}",
                "select": "*",
                "order": "created_at.desc",
            },
        )

    async def create_version(self, values: dict[str, Any]) -> dict[str, Any]:
        rows = await self._db.insert("security_contract_versions", values)
        return rows[0] if isinstance(rows, list) else rows

    async def update_version(self, version_id: str, values: dict[str, Any]) -> dict[str, Any] | None:
        rows = await self._db.update("security_contract_versions", values, params={"id": f"eq.{version_id}"})
        return rows[0] if isinstance(rows, list) and rows else None

    async def get_version(self, version_id: str) -> dict[str, Any] | None:
        return await self._one("security_contract_versions", {"id": f"eq.{version_id}"})

    async def list_versions(self, contract_id: str) -> list[dict[str, Any]]:
        return await self._db.select(
            "security_contract_versions",
            params={
                "contract_id": f"eq.{contract_id}",
                "select": "*",
                "order": "version.desc",
            },
        )

    async def latest_version(self, contract_id: str) -> dict[str, Any] | None:
        rows = await self._db.select(
            "security_contract_versions",
            params={
                "contract_id": f"eq.{contract_id}",
                "select": "*",
                "order": "version.desc",
                "limit": "1",
            },
        )
        return rows[0] if rows else None

    async def latest_approved_version(
        self, *, project_id: str | None = None, workspace_id: str | None = None
    ) -> dict[str, Any] | None:
        params: dict[str, str] = {
            "status": "eq.approved",
            "select": "*",
            "order": "approved_at.desc",
            "limit": "1",
        }
        if project_id:
            params["project_id"] = f"eq.{project_id}"
        elif workspace_id:
            params["workspace_id"] = f"eq.{workspace_id}"
        rows = await self._db.select("security_contract_versions", params=params)
        return rows[0] if rows else None

    async def create_requirements(self, rows: list[dict[str, Any]]) -> None:
        if rows:
            await self._db.insert("security_requirements", rows, prefer="return=minimal")

    async def delete_requirements(self, version_id: str) -> None:
        await self._db.request("DELETE", "security_requirements", params={"contract_version_id": f"eq.{version_id}"})

    async def requirements(self, version_id: str) -> list[dict[str, Any]]:
        return await self._db.select(
            "security_requirements",
            params={
                "contract_version_id": f"eq.{version_id}",
                "select": "*",
                "order": "sort_order.asc",
            },
        )

    # ---------------------------------------------------------------- plans
    async def create_plan(self, values: dict[str, Any]) -> dict[str, Any]:
        rows = await self._db.insert("omniroute_plans", values)
        return rows[0] if isinstance(rows, list) else rows

    async def get_plan(self, plan_id: str) -> dict[str, Any] | None:
        return await self._one("omniroute_plans", {"id": f"eq.{plan_id}"})

    async def update_plan(self, plan_id: str, values: dict[str, Any]) -> None:
        await self._db.update("omniroute_plans", values, params={"id": f"eq.{plan_id}"})

    async def list_plans(self, workspace_id: str, *, limit: int = 20) -> list[dict[str, Any]]:
        return await self._db.select(
            "omniroute_plans",
            params={
                "workspace_id": f"eq.{workspace_id}",
                "select": "*",
                "order": "created_at.desc",
                "limit": str(limit),
            },
        )

    async def create_executions(self, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        await self._db.insert(
            "omniroute_executions",
            rows,
            prefer="resolution=merge-duplicates,return=minimal",
            on_conflict="idempotency_key",
        )

    async def list_executions(self, plan_id: str) -> list[dict[str, Any]]:
        return await self._db.select(
            "omniroute_executions",
            params={
                "plan_id": f"eq.{plan_id}",
                "select": "*",
                "order": "created_at.asc",
            },
        )

    # --------------------------------------------------------- verification
    async def create_verification_run(self, values: dict[str, Any]) -> dict[str, Any]:
        rows = await self._db.insert("contract_verification_runs", values)
        return rows[0] if isinstance(rows, list) else rows

    async def update_verification_run(self, run_id: str, values: dict[str, Any]) -> None:
        await self._db.update("contract_verification_runs", values, params={"id": f"eq.{run_id}"})

    async def get_verification_run(self, run_id: str) -> dict[str, Any] | None:
        return await self._one("contract_verification_runs", {"id": f"eq.{run_id}"})

    async def create_verification_results(self, rows: list[dict[str, Any]]) -> None:
        if rows:
            await self._db.insert("contract_verification_results", rows, prefer="return=minimal")

    async def list_verification_results(self, run_id: str) -> list[dict[str, Any]]:
        return await self._db.select(
            "contract_verification_results",
            params={"run_id": f"eq.{run_id}", "select": "*", "order": "created_at.asc"},
        )

    async def list_verification_runs(self, workspace_id: str, *, project_id: str | None = None) -> list[dict[str, Any]]:
        params: dict[str, str] = {
            "workspace_id": f"eq.{workspace_id}",
            "select": "*",
            "order": "created_at.desc",
            "limit": "50",
        }
        if project_id:
            params["project_id"] = f"eq.{project_id}"
        return await self._db.select("contract_verification_runs", params=params)

    async def create_receipt(self, values: dict[str, Any]) -> dict[str, Any]:
        rows = await self._db.insert("security_receipts", values)
        return rows[0] if isinstance(rows, list) else rows

    async def receipt_for_run(self, run_id: str) -> dict[str, Any] | None:
        return await self._one("security_receipts", {"verification_run_id": f"eq.{run_id}"})

    async def previous_receipt(self, project_id: str) -> dict[str, Any] | None:
        rows = await self._db.select(
            "security_receipts",
            params={
                "project_id": f"eq.{project_id}",
                "select": "*",
                "order": "created_at.desc",
                "limit": "1",
            },
        )
        return rows[0] if rows else None

    async def list_receipts(self, workspace_id: str) -> list[dict[str, Any]]:
        return await self._db.select(
            "security_receipts",
            params={
                "workspace_id": f"eq.{workspace_id}",
                "select": "id,project_id,verification_run_id,contract_version_id,commit_ref,created_at",
                "order": "created_at.desc",
                "limit": "50",
            },
        )

    # --------------------------------------------------------------- github
    async def github_event(self, workspace_id: str, delivery_id: str) -> dict[str, Any] | None:
        return await self._one(
            "github_change_events",
            {"workspace_id": f"eq.{workspace_id}", "delivery_id": f"eq.{delivery_id}"},
        )

    async def create_github_event(self, values: dict[str, Any]) -> dict[str, Any]:
        rows = await self._db.insert(
            "github_change_events",
            values,
            prefer="resolution=ignore-duplicates,return=representation",
            on_conflict="workspace_id,delivery_id",
        )
        return rows[0] if isinstance(rows, list) and rows else values

    async def update_github_event(self, event_id: str, values: dict[str, Any]) -> None:
        await self._db.update("github_change_events", values, params={"id": f"eq.{event_id}"})

    async def list_github_events(self, workspace_id: str, *, project_id: str | None = None) -> list[dict[str, Any]]:
        params: dict[str, str] = {
            "workspace_id": f"eq.{workspace_id}",
            "select": "*",
            "order": "received_at.desc",
            "limit": "50",
        }
        if project_id:
            params["project_id"] = f"eq.{project_id}"
        return await self._db.select("github_change_events", params=params)

    # ----------------------------------------------------------- frameworks
    async def save_framework_detection(self, values: dict[str, Any]) -> None:
        await self._db.insert("framework_detections", values, prefer="return=minimal")

    async def list_framework_detections(self, project_id: str) -> list[dict[str, Any]]:
        return await self._db.select(
            "framework_detections",
            params={
                "project_id": f"eq.{project_id}",
                "select": "*",
                "order": "detected_at.desc",
                "limit": "10",
            },
        )

    # ---------------------------------------------------------------- audit
    async def audit(self, values: dict[str, Any]) -> None:
        try:
            await self._db.insert("audit_events", values, prefer="return=minimal")
        except Exception:  # noqa: BLE001 - audit must never fail the request
            pass
