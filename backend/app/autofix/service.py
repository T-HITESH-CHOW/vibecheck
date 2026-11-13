"""AutoFix service.

Lifecycle: blocked → proposed/validation_failed → pr_created → merged →
verification_pending → verified_resolved | still_present | regression_detected.

Authorization is re-checked here for every object: a workspace id in a URL is
never trusted, and every write happens after `workspace_role()` confirms the
caller's membership. Patches are only pushed after an explicit approval and are
never merged by VibeCheck.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException

from app.autofix.context import ContextUnavailable, FindingContext, gather_context, repository_from_source
from app.autofix.generation import GeneratedPatch, GenerationUnavailable, generate_patch
from app.autofix.patch import FileExpectation, PatchValidation, sha256_text, validate_patch
from app.autofix.reasoning import deterministic_reasoning, explain_finding
from app.config import settings
from app.db import SupabaseRest, require_member, require_role, workspace_role
from app.security import Principal

WRITE_ROLES = ("owner", "admin", "analyst", "developer")
READ_ROLES = WRITE_ROLES + ("viewer",)

OPEN_STATUSES = ("blocked", "proposed", "validation_failed", "pr_created", "merged", "verification_pending")


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


class AutofixService:
    def __init__(self, *, model_client: Any | None = None) -> None:
        self._model = model_client

    # ------------------------------------------------------------ helpers

    async def _role(self, principal: Principal, workspace_id: str) -> str | None:
        return await workspace_role(principal.token, workspace_id)

    def _github_app(self) -> Any:
        from app.integrations.github import GitHubApp

        app = GitHubApp.from_settings()
        if not app.configured:
            raise HTTPException(
                503,
                "The GitHub App is not configured on this deployment, so no branch or pull "
                "request can be created.",
            )
        return app

    async def _installation_ids(self, workspace_id: str) -> set[int]:
        db = SupabaseRest(service=True)
        rows = await db.select(
            "github_installations",
            params={
                "workspace_id": f"eq.{workspace_id}",
                "revoked_at": "is.null",
                "select": "installation_id",
            },
        )
        return {int(row["installation_id"]) for row in rows if row.get("installation_id")}

    async def _require_repository_access(self, workspace_id: str, app: Any, owner: str, repo: str) -> None:
        from app.integrations.github import GitHubError

        ids = await self._installation_ids(workspace_id)
        if not ids:
            raise HTTPException(403, "No GitHub App installation is connected to this workspace.")
        try:
            installation_id = await app.installation_for(owner, repo)
        except GitHubError as exc:
            raise HTTPException(exc.status_code, exc.message) from exc
        if installation_id not in ids:
            raise HTTPException(
                403,
                "That repository belongs to a GitHub installation that is not connected to this workspace.",
            )

    async def _proposal(self, proposal_id: str) -> dict[str, Any]:
        rows = await SupabaseRest(service=True).select(
            "autofix_proposals", params={"id": f"eq.{proposal_id}", "select": "*", "limit": "1"}
        )
        if not rows:
            raise HTTPException(404, "AutoFix proposal was not found.")
        return rows[0]

    async def _authorized_proposal(self, principal: Principal, proposal_id: str, roles=READ_ROLES) -> dict[str, Any]:
        proposal = await self._proposal(proposal_id)
        role = await self._role(principal, str(proposal["workspace_id"]))
        require_role(role, tuple(roles))
        return proposal

    async def _replace_validation(self, proposal_id: str, validation: PatchValidation) -> None:
        db = SupabaseRest(service=True)
        await db.request(
            "DELETE", "autofix_validations", params={"proposal_id": f"eq.{proposal_id}"}
        )
        rows = [
            {
                "proposal_id": proposal_id,
                "check_name": check["check"],
                "status": check["status"],
                "detail": check.get("detail", ""),
            }
            for check in validation.checks
        ]
        if rows:
            await db.insert("autofix_validations", rows)

    async def _store_patch_files(
        self, proposal_id: str, context: FindingContext, validation: PatchValidation
    ) -> None:
        db = SupabaseRest(service=True)
        await db.request("DELETE", "autofix_patches", params={"proposal_id": f"eq.{proposal_id}"})
        expectations = {item.path: item for item in context.files}
        rows = []
        for file in validation.files:
            expectation = expectations.get(file["path"])
            if expectation is None:
                continue
            rows.append(
                {
                    "proposal_id": proposal_id,
                    "file_path": file["path"],
                    "additions": file.get("additions", 0),
                    "deletions": file.get("deletions", 0),
                    "original_sha256": sha256_text(expectation.content),
                    "original_content": expectation.content[:200_000],
                    "patched_content": (validation.patched.get(file["path"]) or "")[:200_000],
                    "diff": file.get("diff", ""),
                }
            )
        if rows:
            await db.insert("autofix_patches", rows)

    def _rescan(self, context: FindingContext):
        """Rescan the patched file with the installed scanners, if any are available."""
        try:
            from app.scanners.native import scan_secrets, scan_static
        except Exception:  # noqa: BLE001
            return None

        path = str(context.finding.get("file_path") or "")
        rule_id = str(context.finding.get("rule_id") or "")

        def run(patched: dict[str, str]) -> dict[str, Any] | None:
            content = patched.get(path)
            if content is None:
                return None
            import tempfile
            from pathlib import Path

            with tempfile.TemporaryDirectory(prefix="vibecheck-autofix-") as root:
                target = Path(root) / "patched" / Path(path).name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
                findings = scan_secrets(target.parent) + scan_static(target.parent)
            identifiers = {str(item.rule_id) for item in findings}
            still = bool(rule_id) and rule_id in identifiers
            new = [item for item in findings if str(item.rule_id) not in {rule_id}]
            return {
                "still_detected": still,
                "new_findings": len(new),
                "tool": "native_secrets+static_checks",
                "detail": (
                    f"Rule {rule_id or 'n/a'} {'is still detected' if still else 'is no longer detected'} "
                    f"in the patched file; {len(new)} other scanner finding(s) are present."
                ),
            }

        return run

    async def _load_context(self, principal: Principal, finding: dict[str, Any], *, app: Any | None = None):
        db = SupabaseRest(principal.token)
        github_app = app
        if github_app is None:
            from app.integrations.github import GitHubApp

            github_app = GitHubApp.from_settings()
        return await gather_context(db, github_app, finding)

    async def _persist_reasoning(
        self,
        principal: Principal,
        *,
        workspace_id: str,
        project_id: str,
        finding_id: str | None,
        kind: str,
        result: dict[str, Any],
        question: str | None = None,
    ) -> dict[str, Any]:
        db = SupabaseRest(service=True)
        rows = await db.insert(
            "ai_reasoning_sessions",
            {
                "workspace_id": workspace_id,
                "project_id": project_id,
                "finding_id": finding_id,
                "kind": kind,
                "question": question[:500] if question else None,
                "status": result.get("status"),
                "model": result.get("model"),
                "prompt_version": result.get("prompt_version"),
                "answer": result,
                "labels": result.get("labels", []),
                "evidence_refs": result.get("evidence_refs", []),
                "created_by": principal.id,
            },
        )
        return (rows or [{}])[0] if isinstance(rows, list) else (rows or {})

    # ----------------------------------------------------------- reasoning

    async def reason_finding(self, principal: Principal, finding_id: str, *, allow_model: bool = True) -> dict[str, Any]:
        db = SupabaseRest(principal.token)
        rows = await db.select("findings", params={"id": f"eq.{finding_id}", "select": "*", "limit": "1"})
        if not rows:
            raise HTTPException(404, "Finding was not found.")
        finding = rows[0]
        role = await self._role(principal, str(finding["workspace_id"]))
        require_role(role, READ_ROLES)

        evidence = await db.select(
            "finding_evidence",
            params={"finding_id": f"eq.{finding_id}", "select": "*", "limit": "20"},
        )
        try:
            context = await gather_context(
                db, self._github_app_or_none(), finding, evidence=evidence
            )
        except ContextUnavailable as exc:
            result = {
                "status": "unavailable",
                "ai_available": False,
                "model": None,
                "prompt_version": "finding-reasoning-v1",
                "labels": ["insufficient_evidence", "needs_manual_review"],
                "sections": {
                    "plain": exc.message,
                    "technical": "",
                    "root_cause": "",
                    "affected_component": finding.get("file_path") or "",
                    "impact": "",
                    "confidence": finding.get("confidence") or "unknown",
                    "uncertainty": "The pinned source could not be read, so no grounded analysis is possible.",
                    "remediation": finding.get("remediation") or "",
                    "verification": "Re-run an assessment against the same target.",
                },
                "evidence_refs": [str(row.get("id")) for row in evidence if row.get("id")],
                "unsupported_refs": [],
                "limitations": [exc.message],
            }
            stored = await self._persist_reasoning(
                principal,
                workspace_id=str(finding["workspace_id"]),
                project_id=str(finding["project_id"]),
                finding_id=finding_id,
                kind="finding",
                result=result,
            )
            return {**result, "session": stored}

        result = await explain_finding(context, allow_model=allow_model, client=self._model)
        stored = await self._persist_reasoning(
            principal,
            workspace_id=str(finding["workspace_id"]),
            project_id=str(finding["project_id"]),
            finding_id=finding_id,
            kind="finding",
            result=result,
        )
        return {**result, "pinned_revision": context.pinned, "session": stored}

    def _github_app_or_none(self) -> Any:
        from app.integrations.github import GitHubApp

        app = GitHubApp.from_settings()
        return app if app.configured else None

    async def latest_reasoning(self, principal: Principal, finding_id: str) -> dict[str, Any]:
        db = SupabaseRest(principal.token)
        rows = await db.select(
            "findings", params={"id": f"eq.{finding_id}", "select": "workspace_id", "limit": "1"}
        )
        if not rows:
            raise HTTPException(404, "Finding was not found.")
        require_member(await self._role(principal, str(rows[0]["workspace_id"])))
        sessions = await db.select(
            "ai_reasoning_sessions",
            params={
                "finding_id": f"eq.{finding_id}",
                "select": "*",
                "order": "created_at.desc",
                "limit": "1",
            },
        )
        return {"session": sessions[0] if sessions else None}

    # ------------------------------------------------------------- autofix

    async def create_proposal(
        self,
        principal: Principal,
        finding_id: str,
        *,
        allow_model: bool = True,
        base_branch: str | None = None,
    ) -> dict[str, Any]:
        db = SupabaseRest(principal.token)
        rows = await db.select("findings", params={"id": f"eq.{finding_id}", "select": "*", "limit": "1"})
        if not rows:
            raise HTTPException(404, "Finding was not found.")
        finding = rows[0]
        role = await self._role(principal, str(finding["workspace_id"]))
        require_role(role, WRITE_ROLES)

        evidence = await db.select(
            "finding_evidence",
            params={"finding_id": f"eq.{finding_id}", "select": "*", "limit": "20"},
        )

        return await self._build(
            principal,
            finding,
            evidence=evidence,
            proposal_id=None,
            allow_model=allow_model,
            base_branch=base_branch,
        )

    async def _build(
        self,
        principal: Principal,
        finding: dict[str, Any],
        *,
        evidence: list[dict[str, Any]] | None,
        proposal_id: str | None,
        allow_model: bool,
        base_branch: str | None,
    ) -> dict[str, Any]:
        """Generate and validate a proposal, creating it or replacing an existing one."""
        try:
            context = await self._load_context(principal, finding)
        except ContextUnavailable as exc:
            if proposal_id:
                await self._patch_proposal(
                    proposal_id,
                    {"status": "blocked", "stage": "context", "blocked_reason": exc.message},
                )
                return await self.get(principal, proposal_id)
            return await self._record_blocked(
                principal, finding, reason=exc.message, reason_code=exc.reason
            )

        repository = repository_from_source(context.source)
        base_branch = (base_branch or (context.source or {}).get("branch") or "").strip() or None
        base_commit = context.pinned if repository else None

        if proposal_id is None:
            record = {
                "workspace_id": finding["workspace_id"],
                "project_id": finding["project_id"],
                "finding_id": finding["id"],
                "source_id": (context.source or {}).get("id"),
                "status": "proposed",
                "stage": "generating",
                "repository_owner": repository.owner if repository else None,
                "repository_repo": repository.repo if repository else None,
                "base_branch": base_branch,
                "base_commit_sha": base_commit,
                "files": [],
                "created_by": principal.id,
            }
            created = (await SupabaseRest(service=True).insert("autofix_proposals", record))[0]
            pid = str(created["id"])
        else:
            pid = proposal_id
            await self._patch_proposal(
                pid,
                {
                    "status": "proposed",
                    "stage": "generating",
                    "source_id": (context.source or {}).get("id"),
                    "repository_owner": repository.owner if repository else None,
                    "repository_repo": repository.repo if repository else None,
                    "base_branch": base_branch,
                    "base_commit_sha": base_commit,
                    "blocked_reason": None,
                    "diff": None,
                    "files": [],
                },
            )

        reasoning = await explain_finding(context, allow_model=allow_model, client=self._model)
        await self._persist_reasoning(
            principal,
            workspace_id=str(finding["workspace_id"]),
            project_id=str(finding["project_id"]),
            finding_id=finding_id,
            kind="finding",
            result=reasoning,
        )

        try:
            generated = await generate_patch(context, client=self._model)
        except GenerationUnavailable as exc:
            await self._patch_proposal(
                pid,
                {
                    "status": "blocked",
                    "stage": "generation",
                    "reasoning": reasoning,
                    "blocked_reason": exc.message,
                    "summary": None,
                    "diff": None,
                },
            )
            return await self.get(principal, pid)

        validation = validate_patch(
            generated.diff,
            context.files,
            allowed_paths={item.path for item in context.files},
            rescan=self._rescan(context),
        )

        await self._replace_validation(pid, validation)
        if validation.files:
            await self._store_patch_files(pid, context, validation)

        await self._patch_proposal(
            pid,
            {
                "status": "proposed" if validation.approvable else "validation_failed",
                "stage": "validated",
                "reasoning": reasoning,
                "summary": generated.summary,
                "diff": generated.diff,
                "files": validation.files,
                "model": generated.model,
                "prompt_version": generated.prompt_version,
                "confidence": generated.confidence,
                "generation": {
                    "root_cause": generated.root_cause,
                    "why_it_fixes": generated.why_it_fixes,
                    "tests": generated.tests,
                    "regressions": generated.regressions,
                    "limitations": context.limitations,
                    "pinned_revision": context.pinned,
                    "files_read": [item.path for item in context.files],
                },
                "base_branch": base_branch,
                "base_commit_sha": base_commit,
            },
        )
        return await self.get(principal, pid)

    async def _record_blocked(
        self, principal: Principal, finding: dict[str, Any], *, reason: str, reason_code: str
    ) -> dict[str, Any]:
        record = {
            "workspace_id": finding["workspace_id"],
            "project_id": finding["project_id"],
            "finding_id": finding["id"],
            "status": "blocked",
            "stage": "context",
            "blocked_reason": reason,
            "reason_code": reason_code,
            "created_by": principal.id,
        }
        created = (await SupabaseRest(service=True).insert("autofix_proposals", record))[0]
        return await self.get(principal, created["id"])

    async def _patch_proposal(self, proposal_id: str, values: dict[str, Any]) -> None:
        values = {**values, "updated_at": utcnow()}
        await SupabaseRest(service=True).update(
            "autofix_proposals", values, params={"id": f"eq.{proposal_id}"}
        )

    async def list_proposals(
        self,
        principal: Principal,
        workspace_id: str,
        *,
        status: str | None = None,
        project_id: str | None = None,
        severity: str | None = None,
        repository: str | None = None,
        since: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        require_member(await self._role(principal, workspace_id))
        db = SupabaseRest(principal.token)
        params: dict[str, str] = {
            "workspace_id": f"eq.{workspace_id}",
            "select": "*",
            "order": "created_at.desc",
            "limit": str(max(1, min(limit, 200))),
        }
        if status:
            params["status"] = f"eq.{status}"
        if project_id:
            params["project_id"] = f"eq.{project_id}"
        if repository:
            params["repository_repo"] = f"eq.{repository}"
        if since:
            params["created_at"] = f"gte.{since}"

        rows = await db.select("autofix_proposals", params=params)
        finding_ids = [str(row["finding_id"]) for row in rows if row.get("finding_id")]
        findings: dict[str, dict[str, Any]] = {}
        if finding_ids:
            found = await db.select(
                "findings",
                params={
                    "id": f"in.({','.join(finding_ids[:100])})",
                    "select": "id,title,severity,status,fingerprint,file_path",
                },
            )
            findings = {str(row["id"]): row for row in found}

        items = []
        for row in rows:
            finding = findings.get(str(row.get("finding_id")), {})
            if severity and finding.get("severity") != severity:
                continue
            items.append(
                {
                    **row,
                    "finding": finding or None,
                    "severity": finding.get("severity"),
                    "finding_title": finding.get("title"),
                }
            )

        counts: dict[str, int] = {}
        for row in rows:
            counts[row.get("status", "unknown")] = counts.get(row.get("status", "unknown"), 0) + 1

        pr_rows = await db.select(
            "autofix_pull_requests",
            params={"workspace_id": f"eq.{workspace_id}", "select": "*", "limit": "200"},
        )
        return {"proposals": items, "counts": counts, "pull_requests": pr_rows}

    async def get(self, principal: Principal, proposal_id: str) -> dict[str, Any]:
        proposal = await self._authorized_proposal(principal, proposal_id)
        db = SupabaseRest(principal.token)
        patches = await db.select(
            "autofix_patches",
            params={"proposal_id": f"eq.{proposal_id}", "select": "*", "order": "file_path.asc"},
        )
        validations = await db.select(
            "autofix_validations",
            params={"proposal_id": f"eq.{proposal_id}", "select": "*", "order": "created_at.asc"},
        )
        prs = await db.select(
            "autofix_pull_requests",
            params={"proposal_id": f"eq.{proposal_id}", "select": "*", "limit": "1"},
        )
        finding_rows = await db.select(
            "findings",
            params={"id": f"eq.{proposal['finding_id']}", "select": "*", "limit": "1"},
        )
        return {
            "proposal": proposal,
            "patches": patches,
            "validations": validations,
            "pull_request": prs[0] if prs else None,
            "finding": finding_rows[0] if finding_rows else None,
            "approvable": self._approvable(proposal, validations),
        }

    @staticmethod
    def _approvable(proposal: dict[str, Any], validations: list[dict[str, Any]]) -> bool:
        if proposal.get("status") not in {"proposed"}:
            return False
        if not proposal.get("diff"):
            return False
        if not validations:
            return False
        return all(row.get("status") != "failed" for row in validations)

    async def regenerate(self, principal: Principal, proposal_id: str, *, allow_model: bool = True) -> dict[str, Any]:
        proposal = await self._authorized_proposal(principal, proposal_id, roles=WRITE_ROLES)
        if proposal.get("status") in {"pr_created", "merged", "verification_pending", "verified_resolved"}:
            raise HTTPException(409, "This proposal already has a pull request and cannot be regenerated.")
        finding_rows = await SupabaseRest(principal.token).select(
            "findings", params={"id": f"eq.{proposal['finding_id']}", "select": "*", "limit": "1"}
        )
        if not finding_rows:
            raise HTTPException(404, "Finding was not found.")
        return await self._build(
            principal,
            finding_rows[0],
            evidence=None,
            proposal_id=proposal_id,
            allow_model=allow_model,
            base_branch=proposal.get("base_branch"),
        )

    async def set_manual_patch(
        self, principal: Principal, proposal_id: str, diff: str, *, note: str = ""
    ) -> dict[str, Any]:
        proposal = await self._authorized_proposal(principal, proposal_id, roles=WRITE_ROLES)
        if proposal.get("status") in {"pr_created", "merged", "verification_pending", "verified_resolved"}:
            raise HTTPException(409, "This proposal already has a pull request.")
        finding_rows = await SupabaseRest(principal.token).select(
            "findings", params={"id": f"eq.{proposal['finding_id']}", "select": "*", "limit": "1"}
        )
        if not finding_rows:
            raise HTTPException(404, "Finding was not found.")
        context = await self._load_context(principal, finding_rows[0])
        validation = validate_patch(
            diff,
            context.files,
            allowed_paths={item.path for item in context.files},
            rescan=self._rescan(context),
        )
        await self._replace_validation(proposal_id, validation)
        if validation.files:
            await self._store_patch_files(proposal_id, context, validation)
        await self._patch_proposal(
            proposal_id,
            {
                "status": "proposed" if validation.approvable else "validation_failed",
                "stage": "manual_review",
                "diff": diff,
                "files": validation.files,
                "summary": (proposal.get("summary") or "") if not note else note[:2000],
                "confidence": "low",
            },
        )
        return await self.get(principal, proposal_id)

    async def reject(self, principal: Principal, proposal_id: str, reason: str = "") -> dict[str, Any]:
        proposal = await self._authorized_proposal(principal, proposal_id, roles=WRITE_ROLES)
        if proposal.get("status") in {"pr_created", "merged"}:
            raise HTTPException(409, "A proposal with a pull request cannot be rejected; close the PR instead.")
        await self._patch_proposal(
            proposal_id,
            {"status": "rejected", "stage": "review", "rejected_reason": reason[:1000] or "Rejected in review."},
        )
        await SupabaseRest(service=True).insert(
            "audit_events",
            {
                "workspace_id": proposal["workspace_id"],
                "actor_id": principal.id,
                "action": "autofix.rejected",
                "entity_type": "autofix_proposal",
                "entity_id": proposal_id,
                "metadata": {"reason": reason[:500]},
            },
        )
        return await self.get(principal, proposal_id)

    async def approve(
        self, principal: Principal, proposal_id: str, *, confirm: bool
    ) -> dict[str, Any]:
        if confirm is not True:
            raise HTTPException(
                400,
                "Explicit approval is required: resend with confirm=true after reviewing the diff.",
            )
        proposal = await self._authorized_proposal(principal, proposal_id, roles=WRITE_ROLES)
        detail = await self.get(principal, proposal_id)

        if proposal.get("status") != "proposed":
            raise HTTPException(409, f"A proposal in state '{proposal.get('status')}' cannot be approved.")
        if not detail["approvable"]:
            raise HTTPException(
                409,
                "Validation has not passed for this proposal, so no branch can be created.",
            )

        owner = proposal.get("repository_owner")
        repo = proposal.get("repository_repo")
        if not owner or not repo or not proposal.get("base_commit_sha"):
            raise HTTPException(
                409,
                "This proposal is not pinned to a GitHub repository commit, so no pull request can be created.",
            )

        app = self._github_app()
        await self._require_repository_access(str(proposal["workspace_id"]), app, owner, repo)

        base_branch = proposal.get("base_branch")
        if not base_branch:
            repository = await app.get_repository(owner, repo)
            base_branch = repository.get("default_branch")
            if base_branch:
                await self._patch_proposal(proposal_id, {"base_branch": base_branch})
        if not base_branch:
            raise HTTPException(409, "The base branch could not be resolved for this repository.")

        patches = detail["patches"]
        if not patches:
            raise HTTPException(409, "The stored patch is empty.")

        branch = f"vibecheck/autofix-{str(proposal['finding_id'])[:8]}-{secrets.token_hex(3)}"

        try:
            await app.create_ref(owner, repo, branch, str(proposal["base_commit_sha"]))
            base_commit = await app.get_commit(owner, repo, str(proposal["base_commit_sha"]))
            base_tree = ((base_commit.get("commit") or {}).get("tree") or {}).get("sha")
            entries = []
            for patch in patches:
                blob = await app.create_blob(owner, repo, patch.get("patched_content") or "")
                entries.append(
                    {
                        "path": patch["file_path"],
                        "mode": "100644",
                        "type": "blob",
                        "sha": blob["sha"],
                    }
                )
            tree = await app.create_tree(owner, repo, entries, base_tree=base_tree)
            commit = await app.create_commit(
                owner,
                repo,
                self._commit_message(proposal, detail),
                tree["sha"],
                [str(proposal["base_commit_sha"])],
            )
            await app.update_ref(owner, repo, branch, commit["sha"])

            body = self._pull_request_body(proposal, detail)
            pull = await app.create_pull_request(
                owner,
                repo,
                head=branch,
                base=str(base_branch),
                title=f"VibeCheck AutoFix: {detail['finding'].get('title', 'security finding')}"[:250],
                body=body,
            )
        except HTTPException:
            raise
        except Exception as exc:  # noqa: BLE001 - GitHubError and transport errors
            message = getattr(exc, "message", str(exc))
            await self._patch_proposal(
                proposal_id,
                {"status": "failed", "stage": "pull_request", "blocked_reason": f"GitHub write failed: {message}"},
            )
            raise HTTPException(getattr(exc, "status_code", 502), f"GitHub write failed: {message}") from exc

        number = int(pull.get("number") or 0)
        if not number or not pull.get("html_url"):
            raise HTTPException(502, "GitHub did not confirm a pull request; nothing was recorded.")

        db = SupabaseRest(service=True)
        await db.insert(
            "autofix_pull_requests",
            {
                "workspace_id": proposal["workspace_id"],
                "project_id": proposal["project_id"],
                "proposal_id": proposal_id,
                "number": number,
                "url": pull.get("html_url"),
                "branch": branch,
                "base": base_branch,
                "state": pull.get("state") or "open",
                "merge_commit_sha": None,
            },
            on_conflict="proposal_id",
        )
        await self._patch_proposal(
            proposal_id,
            {
                "status": "pr_created",
                "stage": "pull_request",
                "proposal_commit_sha": commit["sha"],
                "approved_by": principal.id,
                "approved_at": utcnow(),
            },
        )
        await db.insert(
            "audit_events",
            {
                "workspace_id": proposal["workspace_id"],
                "actor_id": principal.id,
                "action": "autofix.pull_request.created",
                "entity_type": "autofix_proposal",
                "entity_id": proposal_id,
                "metadata": {
                    "repository": f"{owner}/{repo}",
                    "branch": branch,
                    "base": base_branch,
                    "number": number,
                    "url": pull.get("html_url"),
                },
            },
        )
        return await self.get(principal, proposal_id)

    def _commit_message(self, proposal: dict[str, Any], detail: dict[str, Any]) -> str:
        title = (detail.get("finding") or {}).get("title") or "security finding"
        return f"fix: address {title}"[:120] + "\n\nProposed by VibeCheck AutoFix from the assessed evidence."

    def _pull_request_body(self, proposal: dict[str, Any], detail: dict[str, Any]) -> str:
        finding = detail.get("finding") or {}
        generation = proposal.get("generation") or {}
        reasoning = proposal.get("reasoning") or {}
        checks = detail.get("validations") or []
        files = "\n".join(f"- `{row['file_path']}` (+{row.get('additions', 0)}/−{row.get('deletions', 0)})" for row in detail.get("patches") or [])
        validation_lines = "\n".join(
            f"- {row['check_name']}: {row['status']} — {row.get('detail', '')}" for row in checks
        )
        return "\n".join(
            [
                "## VibeCheck AutoFix",
                f"**Finding:** {finding.get('title')} (`{finding.get('id')}`)",
                f"**Severity / confidence:** {finding.get('severity')} / {finding.get('confidence')}",
                f"**Location:** `{finding.get('file_path')}:{finding.get('line_start') or 0}`",
                "",
                "### Root cause",
                (generation.get("root_cause") or reasoning.get("sections", {}).get("root_cause") or "Not established.")[:2000],
                "",
                "### Why this change addresses it",
                (generation.get("why_it_fixes") or reasoning.get("sections", {}).get("remediation") or "")[:2000],
                "",
                "### Files modified",
                files or "- none",
                "",
                "### Validation performed before this PR",
                validation_lines or "- no validation row was recorded",
                "",
                "### Tests",
                "; ".join(generation.get("tests") or []) or "Not run — VibeCheck does not execute repository tests.",
                "",
                "### Remaining uncertainty",
                (reasoning.get("sections", {}).get("uncertainty") or "Review required.")[:1200],
                "",
                "### Verification",
                f"After merge, run verification from the AutoFix proposal `{proposal.get('id')}`. "
                "The original finding is only marked verified when a new assessment confirms it is gone.",
                "",
                "_This pull request was proposed by VibeCheck. It was not merged automatically._",
            ]
        )[:60_000]

    async def verify(self, principal: Principal, proposal_id: str) -> dict[str, Any]:
        """After the PR is merged, import the merge commit and queue a fresh assessment."""
        proposal = await self._authorized_proposal(principal, proposal_id, roles=WRITE_ROLES)
        detail = await self.get(principal, proposal_id)
        pull = detail.get("pull_request")
        if not pull:
            raise HTTPException(409, "No pull request is recorded for this proposal.")

        app = self._github_app()
        owner = proposal.get("repository_owner")
        repo = proposal.get("repository_repo")
        if not owner or not repo:
            raise HTTPException(409, "The repository is missing from this proposal.")
        await self._require_repository_access(str(proposal["workspace_id"]), app, owner, repo)

        live = await app.get_pull_request(owner, repo, int(pull["number"]))
        merged = bool(live.get("merged"))
        merge_sha = live.get("merge_commit_sha")
        state = "closed" if live.get("state") == "closed" and not merged else (live.get("state") or "open")

        db = SupabaseRest(service=True)
        await db.update(
            "autofix_pull_requests",
            {
                "state": "merged" if merged else state,
                "merge_commit_sha": merge_sha,
                "merged_at": utcnow() if merged else None,
                "detail": {"checked_at": utcnow(), "merged": merged},
            },
            params={"proposal_id": f"eq.{proposal_id}"},
        )

        if not merged:
            await self._patch_proposal(
                proposal_id,
                {"status": "pr_created", "stage": "verification", "merged_commit_sha": None},
            )
            return await self.get(principal, proposal_id)

        from app.service import ScanService

        service = ScanService()
        imported = await service.import_github_repository(
            principal,
            workspace_id=str(proposal["workspace_id"]),
            project_id=str(proposal["project_id"]),
            owner=owner,
            repo=repo,
            ref=str(merge_sha),
        )
        run = await service._repo.create_verification(  # noqa: SLF001 - shared repository object
            {
                "workspace_id": proposal["workspace_id"],
                "finding_id": proposal["finding_id"],
                "status": "pending",
                "requested_by": principal.id,
            }
        )
        await service._repo.link_verification_scan(run["id"], imported["scan"]["id"])  # noqa: SLF001

        await self._patch_proposal(
            proposal_id,
            {
                "status": "verification_pending",
                "stage": "verification",
                "merged_commit_sha": merge_sha,
                "verification_scan_id": imported["scan"]["id"],
            },
        )
        await db.insert(
            "audit_events",
            {
                "workspace_id": proposal["workspace_id"],
                "actor_id": principal.id,
                "action": "autofix.verification.queued",
                "entity_type": "autofix_proposal",
                "entity_id": proposal_id,
                "metadata": {"merge_commit_sha": merge_sha, "scan_id": imported["scan"]["id"]},
            },
        )
        return await self.get(principal, proposal_id)

    async def reconcile(self, principal: Principal, proposal_id: str) -> dict[str, Any]:
        """Compare a completed verification scan with the original finding."""
        proposal = await self._authorized_proposal(principal, proposal_id, roles=WRITE_ROLES)
        scan_id = proposal.get("verification_scan_id")
        if not scan_id:
            raise HTTPException(409, "No verification assessment has been queued for this proposal.")
        db = SupabaseRest(principal.token)
        scans = await db.select("scans", params={"id": f"eq.{scan_id}", "select": "*", "limit": "1"})
        if not scans:
            raise HTTPException(404, "Verification assessment was not found.")
        scan = scans[0]
        if scan.get("status") not in {"completed", "failed"}:
            raise HTTPException(409, f"The verification assessment is still {scan.get('status')}.")

        findings = await db.select(
            "findings",
            params={"scan_id": f"eq.{scan_id}", "select": "id,fingerprint,rule_id,file_path,severity"},
        )
        original = await db.select(
            "findings",
            params={"id": f"eq.{proposal['finding_id']}", "select": "*", "limit": "1"},
        )
        if not original:
            raise HTTPException(404, "Original finding was not found.")
        finding = original[0]

        fingerprints = {str(row.get("fingerprint")) for row in findings}
        still_present = str(finding.get("fingerprint")) in fingerprints
        new_in_file = [
            row
            for row in findings
            if row.get("file_path") == finding.get("file_path")
            and str(row.get("fingerprint")) != str(finding.get("fingerprint"))
        ]

        if scan.get("status") == "failed":
            status = "verification_inconclusive"
        elif not still_present and new_in_file:
            status = "regression_detected"
        elif still_present:
            status = "still_present"
        else:
            status = "verified_resolved"

        finding_status = {
            "verified_resolved": "verified",
            "still_present": "still_present",
            "regression_detected": "still_present",
            "verification_inconclusive": "unable_to_verify",
        }[status]

        await SupabaseRest(service=True).update(
            "findings", {"status": finding_status}, params={"id": f"eq.{proposal['finding_id']}"}
        )
        await SupabaseRest(service=True).insert(
            "finding_state_history",
            {
                "workspace_id": proposal["workspace_id"],
                "finding_id": proposal["finding_id"],
                "from_status": finding.get("status"),
                "to_status": finding_status,
                "actor_id": principal.id,
                "reason": f"AutoFix verification from assessment {scan_id}.",
            },
        )
        await self._patch_proposal(
            proposal_id,
            {"status": status, "stage": "verified", "verification_status": finding_status},
        )
        return await self.get(principal, proposal_id)


__all__ = ["AutofixService", "OPEN_STATUSES"]
