"""V2 orchestration service.

Authorization is enforced here: the caller's role in the workspace is read with
the caller's own JWT, and every project-scoped object is re-checked. Writes go
through the service role only after that check.
"""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from app.config import settings
from app.contracts import (
    can_approve,
    can_edit,
    next_version,
    validate_requirements,
)
from app.db import require_member, require_role, workspace_role
from app.omniroute.coordinator import Coordinator
from app.omniroute.decision import decide_requirement, overall_decision
from app.omniroute.executors import build_executors
from app.omniroute.planner import AssessmentRequest, build_plan, plan_from_dict
from app.omniroute.tools import catalogue
from app.omniroute.adapters import detect
from app.receipts import build_receipt, render_html, render_json, render_pdf
from app.security import Principal
from app.v2_repository import V2Repository, utcnow

WRITE_ROLES = ("owner", "admin", "analyst", "developer")
CONTRACT_ROLES = ("owner", "admin", "analyst")
MANAGER_ROLES = ("owner", "admin")
READ_ROLES = WRITE_ROLES + ("viewer",)


class V2Service:
    def __init__(self, repo: V2Repository | None = None) -> None:
        self._repo = repo or V2Repository()

    async def _role(self, principal: Principal, workspace_id: str) -> str | None:
        return await workspace_role(principal.token, workspace_id)

    # ------------------------------------------------------------ catalogue
    def tools(self) -> dict[str, Any]:
        return {"tools": catalogue(), "source": "backend registry"}

    def frameworks(self) -> dict[str, Any]:
        from app.omniroute.adapters import SUPPORTED_FRAMEWORKS

        return {
            "adapters": list(SUPPORTED_FRAMEWORKS),
            "note": "Adapters detect from file names and manifests. Detection is not full support.",
        }

    # ------------------------------------------------------------ contracts
    async def create_contract(
        self,
        principal: Principal,
        workspace_id: str,
        *,
        project_id: str | None,
        name: str,
        description: str,
        requirements: list[dict[str, Any]],
    ) -> dict[str, Any]:
        role = await self._role(principal, workspace_id)
        require_role(role, CONTRACT_ROLES)

        if project_id:
            project = await self._repo.get_project(project_id)
            if not project or project.get("workspace_id") != workspace_id:
                raise HTTPException(404, "Project was not found in this workspace.")

        clean_name = (name or "").strip()
        if not 3 <= len(clean_name) <= 120:
            raise HTTPException(422, "Give the contract a name between 3 and 120 characters.")

        normalized, problems = validate_requirements(requirements or [])
        if problems:
            raise HTTPException(422, {"message": "The contract has problems.", "problems": problems})

        contract = await self._repo.create_contract(
            {
                "workspace_id": workspace_id,
                "project_id": project_id,
                "name": clean_name,
                "description": (description or "").strip()[:2000] or None,
                "status": "draft",
                "current_version": 1,
                "created_by": principal.id,
            }
        )

        version = await self._repo.create_version(
            {
                "contract_id": contract["id"],
                "workspace_id": workspace_id,
                "project_id": project_id,
                "version": 1,
                "status": "draft",
                "requirements_count": len(normalized),
                "created_by": principal.id,
            }
        )
        await self._repo.create_requirements(
            [
                {
                    "workspace_id": workspace_id,
                    "contract_version_id": version["id"],
                    **requirement,
                }
                for requirement in normalized
            ]
        )
        await self._repo.audit(
            {
                "workspace_id": workspace_id,
                "actor_id": principal.id,
                "action": "contract.created",
                "entity_type": "security_contract",
                "entity_id": contract["id"],
                "metadata": {"requirements": len(normalized), "project_id": project_id},
            }
        )
        return {"contract": contract, "version": version, "requirements": normalized}

    async def get_contract(self, principal: Principal, contract_id: str) -> dict[str, Any]:
        contract = await self._repo.get_contract(contract_id)
        if not contract:
            raise HTTPException(404, "Contract was not found.")
        role = await self._role(principal, contract["workspace_id"])
        require_member(role)

        versions = await self._repo.list_versions(contract_id)
        current = next((item for item in versions if item["version"] == contract.get("current_version")), None)
        requirements = await self._repo.requirements(current["id"]) if current else []
        return {"contract": contract, "versions": versions, "requirements": requirements}

    async def list_contracts(self, principal: Principal, workspace_id: str) -> dict[str, Any]:
        role = await self._role(principal, workspace_id)
        require_member(role)
        contracts = await self._repo.list_contracts(workspace_id)
        return {"contracts": contracts}

    async def update_draft(
        self,
        principal: Principal,
        contract_id: str,
        *,
        name: str | None,
        description: str | None,
        requirements: list[dict[str, Any]] | None,
    ) -> dict[str, Any]:
        contract = await self._repo.get_contract(contract_id)
        if not contract:
            raise HTTPException(404, "Contract was not found.")
        role = await self._role(principal, contract["workspace_id"])
        require_role(role, CONTRACT_ROLES)

        version = await self._repo.latest_version(contract_id)
        if not version or not can_edit(version.get("status", "")):
            raise HTTPException(409, "An approved version is immutable. Create a new version to change it.")

        updates: dict[str, Any] = {}
        if name is not None:
            updates["name"] = name.strip()[:120]
        if description is not None:
            updates["description"] = description.strip()[:2000] or None
        if updates:
            await self._repo.update_contract(contract_id, updates)

        if requirements is not None:
            normalized, problems = validate_requirements(requirements)
            if problems:
                raise HTTPException(422, {"message": "The contract has problems.", "problems": problems})
            await self._repo.delete_requirements(version["id"])
            await self._repo.create_requirements(
                [
                    {"workspace_id": contract["workspace_id"], "contract_version_id": version["id"], **item}
                    for item in normalized
                ]
            )
            await self._repo.update_version(version["id"], {"requirements_count": len(normalized)})

        return await self.get_contract(principal, contract_id)

    async def create_version(
        self,
        principal: Principal,
        contract_id: str,
        *,
        requirements: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        contract = await self._repo.get_contract(contract_id)
        if not contract:
            raise HTTPException(404, "Contract was not found.")
        role = await self._role(principal, contract["workspace_id"])
        require_role(role, CONTRACT_ROLES)

        versions = await self._repo.list_versions(contract_id)
        current = await self._repo.latest_version(contract_id)
        base_requirements = requirements
        if base_requirements is None and current:
            base_requirements = await self._repo.requirements(current["id"])

        normalized, problems = validate_requirements(base_requirements or [])
        if problems:
            raise HTTPException(422, {"message": "The contract has problems.", "problems": problems})

        number = next_version([item.get("version") for item in versions])
        version = await self._repo.create_version(
            {
                "contract_id": contract_id,
                "workspace_id": contract["workspace_id"],
                "project_id": contract.get("project_id"),
                "version": number,
                "status": "draft",
                "requirements_count": len(normalized),
                "created_by": principal.id,
            }
        )
        await self._repo.create_requirements(
            [
                {"workspace_id": contract["workspace_id"], "contract_version_id": version["id"], **item}
                for item in normalized
            ]
        )
        await self._repo.audit(
            {
                "workspace_id": contract["workspace_id"],
                "actor_id": principal.id,
                "action": "contract.version.created",
                "entity_type": "security_contract_version",
                "entity_id": version["id"],
                "metadata": {"version": number},
            }
        )
        return {"version": version, "requirements": normalized}

    async def approve_version(
        self, principal: Principal, contract_id: str, version_id: str
    ) -> dict[str, Any]:
        contract = await self._repo.get_contract(contract_id)
        if not contract:
            raise HTTPException(404, "Contract was not found.")
        role = await self._role(principal, contract["workspace_id"])
        require_role(role, MANAGER_ROLES)

        version = await self._repo.get_version(version_id)
        if not version or version.get("contract_id") != contract_id:
            raise HTTPException(404, "Contract version was not found.")
        if not can_approve(version.get("status", "")):
            raise HTTPException(409, "Only a draft version can be approved.")

        requirements = await self._repo.requirements(version_id)
        if not requirements:
            raise HTTPException(409, "An empty contract cannot be approved.")

        approved = await self._repo.update_version(
            version_id,
            {"status": "approved", "approved_by": principal.id, "approved_at": utcnow()},
        )
        await self._repo.update_contract(
            contract_id,
            {"status": "approved", "current_version": version["version"]},
        )
        await self._repo.audit(
            {
                "workspace_id": contract["workspace_id"],
                "actor_id": principal.id,
                "action": "contract.approved",
                "entity_type": "security_contract_version",
                "entity_id": version_id,
                "metadata": {"version": version["version"], "requirements": len(requirements)},
            }
        )
        return {"version": approved, "requirements": requirements}

    # --------------------------------------------------------------- plans
    async def create_plan(
        self,
        principal: Principal,
        workspace_id: str,
        *,
        project_id: str,
        objective: str,
        contract_version_id: str | None,
        changed_files: list[str],
        allow_model: bool,
    ) -> dict[str, Any]:
        role = await self._role(principal, workspace_id)
        require_role(role, WRITE_ROLES)

        project = await self._repo.get_project(project_id)
        if not project or project.get("workspace_id") != workspace_id:
            raise HTTPException(404, "Project was not found in this workspace.")

        version: dict[str, Any] | None = None
        if contract_version_id:
            version = await self._repo.get_version(contract_version_id)
            if not version or version.get("workspace_id") != workspace_id:
                raise HTTPException(404, "Contract version was not found.")
            if version.get("status") != "approved":
                raise HTTPException(409, "Only an approved contract version can be planned against.")
        else:
            version = await self._repo.latest_approved_version(project_id=project_id)

        requirements = await self._repo.requirements(version["id"]) if version else []

        source = await self._repo.latest_source(project_id)
        scan = await self._repo.latest_scan(project_id)
        coverage = (scan or {}).get("coverage") or {}
        if isinstance(coverage, str):
            coverage = {}
        technologies = coverage.get("technologies") if isinstance(coverage, dict) else []
        files: list[str] = []
        manifests: dict[str, str] = {}

        request = AssessmentRequest(
            objective=objective or "Assess the approved security contract.",
            project_id=project_id,
            contract_version_id=(version or {}).get("id"),
            technologies=[str(item) for item in (technologies or [])],
            frameworks=[],
            file_count=int((source or {}).get("file_count") or 0),
            has_lockfiles=False,
            changed_files=[str(item) for item in changed_files][:200],
            requirements=requirements,
            has_source=bool(source and source.get("storage_path")),
            has_target_url=bool(project.get("website_url")),
            allow_model=bool(allow_model),
        )
        plan = await build_plan(request)

        stored = await self._repo.create_plan(
            {
                "workspace_id": workspace_id,
                "project_id": project_id,
                "contract_version_id": (version or {}).get("id"),
                "objective": plan.objective,
                "plan": plan.as_dict(),
                "source": plan.source,
                "status": "planned",
                "created_by": principal.id,
            }
        )
        await self._repo.audit(
            {
                "workspace_id": workspace_id,
                "actor_id": principal.id,
                "action": "plan.created",
                "entity_type": "omniroute_plan",
                "entity_id": stored["id"],
                "metadata": {"steps": len(plan.steps), "source": plan.source},
            }
        )
        return {"plan": stored, "steps": plan.as_dict()["steps"], "requirements": requirements}

    async def get_plan(self, principal: Principal, plan_id: str) -> dict[str, Any]:
        row = await self._repo.get_plan(plan_id)
        if not row:
            raise HTTPException(404, "Plan was not found.")
        role = await self._role(principal, row["workspace_id"])
        require_member(role)
        executions = await self._repo.list_executions(plan_id)
        return {"plan": row, "executions": executions}

    async def execute_plan(self, principal: Principal, plan_id: str) -> dict[str, Any]:
        row = await self._repo.get_plan(plan_id)
        if not row:
            raise HTTPException(404, "Plan was not found.")
        role = await self._role(principal, row["workspace_id"])
        require_role(role, WRITE_ROLES)

        plan = plan_from_dict(row.get("plan") or {})
        project = await self._repo.get_project(row["project_id"])
        if not project:
            raise HTTPException(404, "Project was not found.")

        version = None
        if row.get("contract_version_id"):
            version = await self._repo.get_version(row["contract_version_id"])
        requirements = await self._repo.requirements(version["id"]) if version else []

        source = await self._repo.latest_source(row["project_id"])
        source_root: str | None = None
        tmp: tempfile.TemporaryDirectory[str] | None = None
        if source and source.get("storage_path"):
            from app.storage import read_source, safe_extract

            try:
                data = read_source(source["storage_path"])
                tmp = tempfile.TemporaryDirectory(prefix="vibecheck-plan-")
                root = Path(tmp.name) / "src"
                safe_extract(data, root)
                source_root = str(root)
            except Exception:  # noqa: BLE001 - absence is reported by the executor
                source_root = None

        files: list[str] = []
        if source_root:
            files = [
                path.relative_to(source_root).as_posix()
                for path in Path(source_root).rglob("*")
                if path.is_file()
            ][:8000]

        previous = {
            execution.get("tool"): execution.get("status")
            for execution in await self._repo.list_executions(plan_id)
        }
        already = {
            str(item.get("step_id"))
            for item in await self._repo.list_executions(plan_id)
            if item.get("status") in ("completed", "failed", "timeout", "skipped", "duplicate")
        }

        context = {
            "project": project,
            "requirements": requirements,
            "files": files,
            "manifests": {},
            "changed_files": (row.get("plan") or {}).get("changed_files") or [],
            "source_root": source_root,
            "target_url": project.get("website_url"),
            "previous_executions": previous,
        }

        coordinator = Coordinator(build_executors(), max_attempts=settings.max_attempts)
        record = await coordinator.execute(plan, context, plan_key=plan_id, already_run=already)

        executions = [
            {
                "workspace_id": row["workspace_id"],
                "plan_id": plan_id,
                "step_id": item.step_id,
                "tool": item.tool,
                "status": item.status,
                "attempts": item.attempts,
                "duration_ms": item.duration_ms,
                "detail": item.detail[:2000],
                "evidence": item.evidence,
                "error_message": item.error,
                "idempotency_key": f"{plan_id}:{item.step_id}",
                "started_at": item.started_at,
                "finished_at": item.finished_at,
            }
            for item in record.executions
        ]
        await self._repo.create_executions(executions)

        statuses = {item.status for item in record.executions}
        plan_status = "completed" if statuses <= {"completed", "skipped", "duplicate"} else "failed"
        await self._repo.update_plan(plan_id, {"status": plan_status})

        detection = record.by_tool("framework_detection")
        if detection and detection.status == "completed" and detection.evidence:
            await self._repo.save_framework_detection(
                {
                    "workspace_id": row["workspace_id"],
                    "project_id": row["project_id"],
                    "source_id": (source or {}).get("id"),
                    "frameworks": detection.evidence.get("frameworks") or [],
                }
            )

        verification = None
        isolation = record.by_tool("tenant_isolation_proof")
        if isolation and isolation.status == "completed" and isolation.evidence:
            verification = await self._persist_verification(
                principal,
                workspace_id=row["workspace_id"],
                project_id=row["project_id"],
                contract_version_id=row.get("contract_version_id"),
                fixture=isolation.evidence,
                source="plan",
                executions=[item.as_dict() for item in record.executions],
            )

        if tmp:
            tmp.cleanup()

        return {
            "plan_id": plan_id,
            "status": plan_status,
            "executions": [item.as_dict() for item in record.executions],
            "verification_run": (verification or {}).get("run"),
        }

    # -------------------------------------------------------- verification
    async def run_tenant_isolation(
        self,
        principal: Principal,
        workspace_id: str,
        project_id: str,
        *,
        contract_version_id: str | None,
    ) -> dict[str, Any]:
        role = await self._role(principal, workspace_id)
        require_role(role, WRITE_ROLES)

        project = await self._repo.get_project(project_id)
        if not project or project.get("workspace_id") != workspace_id:
            raise HTTPException(404, "Project was not found in this workspace.")

        version = None
        if contract_version_id:
            version = await self._repo.get_version(contract_version_id)
            if not version or version.get("workspace_id") != workspace_id:
                raise HTTPException(404, "Contract version was not found.")
        if version is None:
            version = await self._repo.latest_approved_version(project_id=project_id)

        requirements = await self._repo.requirements(version["id"]) if version else []
        mapping: dict[str, list[str]] = {}
        for requirement in requirements:
            mapping.setdefault(str(requirement.get("category")), []).append(str(requirement.get("key")))

        from app.verification.tenant_isolation import run_fixture

        fixture = run_fixture(mapping or None)
        persisted = await self._persist_verification(
            principal,
            workspace_id=workspace_id,
            project_id=project_id,
            contract_version_id=(version or {}).get("id"),
            fixture=fixture,
            source="manual",
        )
        return persisted

    async def _persist_verification(
        self,
        principal: Principal,
        *,
        workspace_id: str,
        project_id: str,
        contract_version_id: str | None,
        fixture: dict[str, Any],
        source: str,
        executions: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        version = await self._repo.get_version(contract_version_id) if contract_version_id else None
        requirements = await self._repo.requirements(version["id"]) if version else []

        run = await self._repo.create_verification_run(
            {
                "workspace_id": workspace_id,
                "project_id": project_id,
                "contract_version_id": contract_version_id,
                "kind": "tenant_isolation_proof",
                "status": "completed",
                "fixture_version": fixture.get("fixture_version"),
                "summary": fixture.get("summary"),
                "initiated_by": principal.id,
                "completed_at": utcnow(),
            }
        )

        by_key = {str(item.get("key")): item for item in requirements}
        rows = []
        for result in fixture.get("results") or []:
            keys = [str(key) for key in (result.get("requirement_keys") or [])]
            for key in keys or [None]:
                requirement = by_key.get(key) if key else None
                rows.append(
                    {
                        "run_id": run["id"],
                        "workspace_id": workspace_id,
                        "requirement_id": (requirement or {}).get("id"),
                        "requirement_key": key or result.get("scenario_key"),
                        "scenario_key": result.get("scenario_key"),
                        "status": result.get("status"),
                        "expected": result.get("expected"),
                        "actual": result.get("actual"),
                        "evidence": result.get("evidence"),
                        "error_detail": result.get("error_detail"),
                    }
                )
        await self._repo.create_verification_results(rows)
        results = await self._repo.list_verification_results(run["id"])

        decisions = [
            decide_requirement(
                requirement_key=str(requirement.get("key")),
                results=results,
                has_tool=True,
                supported=True,
            )
            for requirement in requirements
        ]
        overall = overall_decision(decisions) if decisions else {
            "state": "unverified",
            "reason": "No contract version was attached, so no requirement can be decided.",
            "counts": {},
        }

        contract = None
        if version:
            contract = {
                "contract_id": version.get("contract_id"),
                "version": version.get("version"),
                "approved_at": version.get("approved_at"),
                "requirements": requirements,
            }

        previous = await self._repo.previous_receipt(project_id)
        comparison = None
        if previous and isinstance(previous.get("payload"), dict):
            before = (previous["payload"].get("overall") or {}).get("counts") or {}
            after = overall.get("counts") or {}
            comparison = {
                "previous_receipt": previous.get("id"),
                "before": before,
                "after": after,
                "delta": {
                    key: int(after.get(key, 0)) - int(before.get(key, 0))
                    for key in set(before) | set(after)
                },
            }

        record_project = await self._repo.get_project(project_id) or {}
        receipt_executions = executions or [
            {
                "tool": "tenant_isolation_proof",
                "status": "completed",
                "attempts": 1,
                "detail": (fixture.get("summary") or {}).get("headline")
                or "The synthetic isolation scenarios executed.",
            }
        ]

        receipt = build_receipt(
            workspace={"id": workspace_id},
            project=record_project,
            contract=contract or {},
            run={**run, "repository": record_project.get("repository_url")},
            results=results,
            executions=receipt_executions,
            decisions=decisions,
            overall=overall,
            comparison=comparison,
            limitations=fixture.get("limitations"),
        )
        stored_receipt = await self._repo.create_receipt(
            {
                "workspace_id": workspace_id,
                "project_id": project_id,
                "verification_run_id": run["id"],
                "contract_version_id": contract_version_id,
                "commit_ref": None,
                "payload": receipt.as_dict(),
            }
        )

        await self._repo.audit(
            {
                "workspace_id": workspace_id,
                "actor_id": principal.id,
                "action": f"verification.{source}.completed",
                "entity_type": "contract_verification_run",
                "entity_id": run["id"],
                "metadata": {
                    "project_id": project_id,
                    "contract_version_id": contract_version_id,
                    "scenarios": len(fixture.get("results") or []),
                    "overall": overall.get("state"),
                },
            }
        )

        return {
            "run": run,
            "results": results,
            "decisions": decisions,
            "overall": overall,
            "receipt": stored_receipt,
        }

    async def list_verification(
        self, principal: Principal, workspace_id: str, *, project_id: str | None = None
    ) -> dict[str, Any]:
        role = await self._role(principal, workspace_id)
        require_member(role)
        runs = await self._repo.list_verification_runs(workspace_id, project_id=project_id)
        return {"runs": runs}

    async def get_verification(self, principal: Principal, run_id: str) -> dict[str, Any]:
        run = await self._repo.get_verification_run(run_id)
        if not run:
            raise HTTPException(404, "Verification run was not found.")
        role = await self._role(principal, run["workspace_id"])
        require_member(role)
        results = await self._repo.list_verification_results(run_id)
        receipt = await self._repo.receipt_for_run(run_id)
        return {"run": run, "results": results, "receipt": receipt}

    async def receipt_download(
        self, principal: Principal, run_id: str, *, output: str = "json"
    ) -> tuple[bytes, str, str]:
        run = await self._repo.get_verification_run(run_id)
        if not run:
            raise HTTPException(404, "Verification run was not found.")
        role = await self._role(principal, run["workspace_id"])
        require_member(role)

        receipt_row = await self._repo.receipt_for_run(run_id)
        if not receipt_row:
            raise HTTPException(404, "No receipt was stored for this run.")

        project = await self._repo.get_project(run["project_id"]) or {}
        contract = await self._repo.get_version(run["contract_version_id"]) if run.get("contract_version_id") else None
        requirements = await self._repo.requirements(contract["id"]) if contract else []
        results = await self._repo.list_verification_results(run_id)
        payload = receipt_row.get("payload") or {}

        # Reuse the execution list captured when the run completed. Rebuilding
        # from an empty list made a downloaded receipt claim no check ran.
        stored_executions: list[dict[str, Any]] = []
        for item in payload.get("executed_checks") or []:
            if isinstance(item, dict):
                stored_executions.append({**item, "status": item.get("status") or "completed"})
        for item in payload.get("not_executed_checks") or []:
            if isinstance(item, dict):
                stored_executions.append({**item, "status": item.get("status") or "skipped"})

        receipt = build_receipt(
            workspace={"id": run["workspace_id"]},
            project=project,
            contract={
                "contract_id": (contract or {}).get("contract_id"),
                "version": (contract or {}).get("version"),
                "approved_at": (contract or {}).get("approved_at"),
                "requirements": requirements,
            },
            run=run,
            results=results,
            executions=stored_executions,
            decisions=payload.get("decisions") or [],
            overall=payload.get("overall") or {},
            comparison=payload.get("previous_assessment"),
            limitations=payload.get("limitations"),
        )

        filename = f"vibecheck-security-receipt-{run_id[:8]}"
        if output == "html":
            return render_html(receipt).encode(), "text/html; charset=utf-8", f"{filename}.html"
        if output == "pdf":
            return render_pdf(receipt), "application/pdf", f"{filename}.pdf"
        return render_json(receipt).encode(), "application/json", f"{filename}.json"

    async def evidence(self, principal: Principal, workspace_id: str) -> dict[str, Any]:
        role = await self._role(principal, workspace_id)
        require_member(role)
        plans = await self._repo.list_plans(workspace_id, limit=10)
        executions: list[dict[str, Any]] = []
        for plan in plans[:5]:
            executions.extend(await self._repo.list_executions(plan["id"]))
        runs = await self._repo.list_verification_runs(workspace_id)
        results: list[dict[str, Any]] = []
        for run in runs[:5]:
            results.extend(await self._repo.list_verification_results(run["id"]))
        receipts = await self._repo.list_receipts(workspace_id)
        return {
            "plans": plans,
            "executions": executions,
            "verification_runs": runs,
            "verification_results": results,
            "receipts": receipts,
        }

    async def frameworks_for_project(self, principal: Principal, project_id: str) -> dict[str, Any]:
        project = await self._repo.get_project(project_id)
        if not project:
            raise HTTPException(404, "Project was not found.")
        role = await self._role(principal, project["workspace_id"])
        require_member(role)

        source = await self._repo.latest_source(project_id)
        profiles: list[dict[str, Any]] = []
        detected_from = "project metadata"
        if source and source.get("storage_path"):
            from app.storage import read_source, safe_extract

            try:
                data = read_source(source["storage_path"])
                with tempfile.TemporaryDirectory(prefix="vibecheck-detect-") as tmp:
                    root = Path(tmp) / "src"
                    safe_extract(data, root)
                    from app.omniroute.adapters import detect_from_tree

                    found = await asyncio.to_thread(detect_from_tree, root)
                    profiles = [profile.as_dict() for profile in found]
                    detected_from = "stored source snapshot"
            except Exception:  # noqa: BLE001 - absence is reported
                profiles = []
        if not profiles and project.get("website_url"):
            detected_from = "no source snapshot; framework unknown from metadata"

        return {"project_id": project_id, "frameworks": profiles, "detected_from": detected_from}

    # --------------------------------------------------------------- github
    async def github_webhook(
        self,
        *,
        event: str,
        delivery: str | None,
        body: bytes,
        signature: str | None,
    ) -> dict[str, Any]:
        from app.github_intel import normalize_event, security_impact
        from app.integrations.github import verify_webhook_signature

        secret = settings.github_webhook_secret
        if not secret:
            raise HTTPException(503, "GITHUB_WEBHOOK_SECRET is not configured; events are refused.")
        if not verify_webhook_signature(secret, body, signature):
            raise HTTPException(401, "Webhook signature did not verify.")

        import json as _json

        try:
            payload = _json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise HTTPException(400, "Webhook body was not valid JSON.") from exc

        change = normalize_event(event, payload, delivery)
        if change is None:
            return {"accepted": False, "reason": f"Event '{event}' is not handled by this build."}

        project = await self._repo.project_by_repository(change.repository)
        if not project:
            return {
                "accepted": True,
                "processed": False,
                "reason": "No project references this repository, so nothing was assessed.",
                "delivery_id": change.delivery_id,
            }

        existing = await self._repo.github_event(project["workspace_id"], change.delivery_id)
        if existing:
            return {"accepted": True, "duplicate": True, "event": existing}

        version = await self._repo.latest_approved_version(project_id=project["id"])
        requirements = await self._repo.requirements(version["id"]) if version else []
        impact = security_impact(change.changed_files, requirements)

        stored = await self._repo.create_github_event(
            {
                "workspace_id": project["workspace_id"],
                "project_id": project["id"],
                "delivery_id": change.delivery_id,
                "event": change.event,
                "action": change.action,
                "repository": change.repository,
                "ref": change.ref,
                "commit_sha": change.commit_sha,
                "changed_files": change.changed_files,
                "impact": impact,
                "status": "received",
            }
        )

        plan_row = None
        if impact["requires_assessment"] and requirements:
            source = await self._repo.latest_source(project["id"])
            plan = await build_plan(
                AssessmentRequest(
                    objective=(
                        "Reassess requirements affected by "
                        f"{change.repository}@{change.commit_sha or change.ref}"
                    ),
                    project_id=project["id"],
                    contract_version_id=version["id"],
                    requirements=requirements,
                    changed_files=change.changed_files,
                    has_source=bool(source and source.get("storage_path")),
                    has_target_url=bool(project.get("website_url")),
                    allow_model=False,
                )
            )
            plan_row = await self._repo.create_plan(
                {
                    "workspace_id": project["workspace_id"],
                    "project_id": project["id"],
                    "contract_version_id": version["id"],
                    "objective": plan.objective,
                    "plan": plan.as_dict(),
                    "source": plan.source,
                    "status": "planned",
                    "created_by": None,
                }
            )

        if isinstance(stored, dict) and stored.get("id"):
            await self._repo.update_github_event(
                stored["id"],
                {
                    "status": "processed" if plan_row else "recorded",
                    "processed_at": utcnow(),
                },
            )

        return {
            "accepted": True,
            "processed": True,
            "event": change.as_dict(),
            "impact": impact,
            "plan_id": (plan_row or {}).get("id"),
        }

    async def list_github_events(
        self, principal: Principal, workspace_id: str, *, project_id: str | None = None
    ) -> dict[str, Any]:
        role = await self._role(principal, workspace_id)
        require_member(role)
        events = await self._repo.list_github_events(workspace_id, project_id=project_id)
        return {"events": events}

    async def stored_framework_detections(self, project_id: str) -> list[dict[str, Any]]:
        return await self._repo.list_framework_detections(project_id)
