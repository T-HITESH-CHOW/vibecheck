"""Scan service.

Authorization lives here, not in the UI:
  * the caller's own JWT is used to read workspace_members (RLS applies)
  * every source, project, scan and finding is re-checked against that
    workspace, so a client-supplied id from another tenant is a 404
  * privileged writes go through the service role only after that check
"""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import HTTPException, status

from app.db import SupabaseRest, require_member, require_role, workspace_role
from app.repository import ScanRepository, utcnow
from app.quota import ScanQuota
from app.scanners.health import scanner_status
from app.scanners.registry import availability
from app.security import Principal
from app.storage import inspect_zip, sha256, store_source

SEMGREP_DEPTHS = ("light", "standard", "deep")


def resolve_scanners(
    scanners: list[str] | None, semgrep: dict[str, Any] | None
) -> tuple[list[str], dict[str, Any]]:
    """Turn a client selection into queued job kinds plus a recorded config.

    The client may name checks; it may not add one that is not in the registry,
    and a disabled scanner is never queued.
    """
    selected = list(scanners) if scanners else list(JOB_KINDS)
    unknown = sorted({name for name in selected if name not in JOB_KINDS})
    if unknown:
        raise HTTPException(422, f"Unknown scanner: {', '.join(unknown)}")

    requested: dict[str, Any] = {}
    if semgrep is not None:
        enabled = bool(semgrep.get("enabled", True))
        if enabled and "semgrep" not in selected:
            selected.append("semgrep")
        if not enabled:
            selected = [name for name in selected if name != "semgrep"]

        depth = str(semgrep.get("depth") or "standard")
        if depth not in SEMGREP_DEPTHS:
            raise HTTPException(422, "Semgrep depth must be light, standard or deep.")
        exclude = semgrep.get("exclude") or []
        languages = semgrep.get("languages") or []
        requested["semgrep"] = {
            "enabled": enabled,
            "depth": depth,
            "timeout_seconds": semgrep.get("timeout_seconds"),
            "exclude": [str(item)[:120] for item in exclude][:20],
            "languages": [str(item)[:40] for item in languages][:20],
        }

    ordered = [name for name in JOB_KINDS if name in selected]
    if not ordered:
        raise HTTPException(422, "At least one scanner has to be enabled for a scan.")

    requested["scanners"] = ordered
    requested["requested_at"] = utcnow()
    return ordered, requested

JOB_KINDS = [
    "native_secrets",
    "static_checks",
    "semgrep",
    "gitleaks",
    "osv",
    "trivy",
    "checkov",
    "syft",
]
WRITE_ROLES = ("owner", "admin", "analyst", "developer")
MANAGER_ROLES = ("owner", "admin", "analyst")
READ_ROLES = WRITE_ROLES + ("viewer",)


class ScanService:
    def __init__(
        self, repo: ScanRepository | None = None, quota: ScanQuota | None = None
    ) -> None:
        self._repo = repo or ScanRepository()
        # Injected in tests. In production this talks to the SECURITY DEFINER
        # functions that own the counter; it is never optional by policy.
        self._quota = quota if quota is not None else ScanQuota()

    async def _role(self, principal: Principal, workspace_id: str) -> str | None:
        return await workspace_role(principal.token, workspace_id)

    async def create_scan(
        self,
        principal: Principal,
        *,
        workspace_id: str,
        project_id: str,
        source_id: str,
        trigger: str = "manual",
        scanners: list[str] | None = None,
        semgrep: dict[str, Any] | None = None,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        kinds, requested = resolve_scanners(scanners, semgrep)

        # Three independent reads: the caller's role, the project and the
        # source. Sequentially they cost three Supabase round trips before the
        # scan is even created.
        role, project, source = await asyncio.gather(
            self._role(principal, workspace_id),
            self._repo.get_project(project_id),
            self._repo.get_source(source_id),
        )
        require_role(role, WRITE_ROLES)

        if not project or project.get("workspace_id") != workspace_id:
            raise HTTPException(404, "Project was not found in this workspace.")

        if not source or source.get("project_id") != project_id:
            raise HTTPException(404, "Source snapshot was not found for this project.")

        # Everything that can reject the request has already run. Only now is a
        # scan taken from the allowance, and it is given back if the insert
        # fails, so a failure before acceptance never costs the user a scan.
        consumed = await self._quota.consume(
            principal.id,
            route="scan",
            request_id=request_id,
            workspace_id=workspace_id,
        )
        try:
            scan = await self._repo.create_scan(
                {
                    "workspace_id": workspace_id,
                    "project_id": project_id,
                    "source_id": source_id,
                    "user_id": principal.id,
                    "trigger": trigger,
                    "status": "queued",
                    "findings_total": 0,
                    "coverage": {
                        "scanners": {},
                        "tool_runs": [],
                        "technologies": [],
                        "limitations": [],
                        "requested": requested,
                    },
                },
                kinds,
            )
        except Exception:
            await self._quota.refund(principal.id, consumed["key"])
            raise

        await self._repo.audit(
            {
                "workspace_id": workspace_id,
                "actor_id": principal.id,
                "action": "scan.created",
                "entity_type": "scan",
                "entity_id": scan["id"],
                "metadata": {
                    "trigger": trigger,
                    "project_id": project_id,
                    "scanners": kinds,
                },
            }
        )
        return scan

    async def upload_source(
        self,
        principal: Principal,
        *,
        workspace_id: str,
        project_id: str,
        filename: str,
        data: bytes,
    ) -> dict[str, Any]:
        role = await self._role(principal, workspace_id)
        require_role(role, WRITE_ROLES)

        project = await self._repo.get_project(project_id)
        if not project or project.get("workspace_id") != workspace_id:
            raise HTTPException(404, "Project was not found in this workspace.")

        if not filename.lower().endswith(".zip"):
            raise HTTPException(400, "Only .zip source archives are accepted.")

        info = inspect_zip(data)  # raises ArchiveError -> handled by the API
        path = store_source(workspace_id, project_id, filename, data)

        source = await self._repo.create_source(
            {
                "workspace_id": workspace_id,
                "project_id": project_id,
                "kind": "zip",
                "label": filename.rsplit("/", 1)[-1][:120],
                "storage_path": path,
                "sha256": sha256(data),
                "size_bytes": len(data),
                "file_count": info["file_count"],
                "created_by": principal.id,
            }
        )

        await self._repo.audit(
            {
                "workspace_id": workspace_id,
                "actor_id": principal.id,
                "action": "source.uploaded",
                "entity_type": "project_source",
                "entity_id": source["id"],
                "metadata": {"bytes": len(data), "files": info["file_count"]},
            }
        )
        return source

    async def cancel_scan(
        self, principal: Principal, scan_id: str
    ) -> dict[str, Any]:
        scan = await self._repo.get_scan(scan_id)
        if not scan:
            raise HTTPException(404, "Scan was not found.")

        role = await self._role(principal, scan["workspace_id"])
        require_role(role, MANAGER_ROLES)

        if scan["status"] in ("completed", "failed", "cancelled"):
            raise HTTPException(409, "This scan is already in a terminal state.")

        await self._repo.cancel(scan_id)
        await self._repo.audit(
            {
                "workspace_id": scan["workspace_id"],
                "actor_id": principal.id,
                "action": "scan.cancelled",
                "entity_type": "scan",
                "entity_id": scan_id,
            }
        )
        updated = await self._repo.get_scan(scan_id)
        return updated or scan

    async def request_verification(
        self,
        principal: Principal,
        finding_id: str,
        source_id: str,
        *,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        finding = await self._repo.get_finding(finding_id)
        if not finding:
            raise HTTPException(404, "Finding was not found.")

        role = await self._role(principal, finding["workspace_id"])
        require_role(role, WRITE_ROLES)

        source = await self._repo.get_source(source_id)
        if not source or source.get("project_id") != finding["project_id"]:
            raise HTTPException(404, "The verification source was not found for this project.")

        # A verification re-scans source, so it consumes one scan like any other
        # accepted assessment, including when triggered from a finding page.
        consumed = await self._quota.consume(
            principal.id,
            route="verification",
            request_id=request_id,
            workspace_id=finding["workspace_id"],
        )
        try:
            run = await self._repo.create_verification(
                {
                    "workspace_id": finding["workspace_id"],
                    "finding_id": finding_id,
                    "status": "pending",
                    "requested_by": principal.id,
                }
            )

            scan = await self._repo.create_scan(
                {
                    "workspace_id": finding["workspace_id"],
                    "project_id": finding["project_id"],
                    "source_id": source_id,
                    "user_id": principal.id,
                    "trigger": "verification",
                    "status": "queued",
                    "findings_total": 0,
                },
                JOB_KINDS,
            )
        except Exception:
            await self._quota.refund(principal.id, consumed["key"])
            raise
        await self._repo.link_verification_scan(run["id"], scan["id"])

        await self._repo.audit(
            {
                "workspace_id": finding["workspace_id"],
                "actor_id": principal.id,
                "action": "verification.requested",
                "entity_type": "finding",
                "entity_id": finding_id,
                "metadata": {"scan_id": scan["id"]},
            }
        )

        return {"verification_run": run, "scan": scan}

    async def assess_url(
        self,
        principal: Principal,
        *,
        workspace_id: str,
        project_id: str,
        source_url: str,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        """Fetch one authorised URL and persist the result as a completed scan.

        The fetch is guarded (see app.assessment.urlguard) and only reads headers
        plus a bounded prefix of the body. Findings are stored through the same
        repository the worker uses, so reports and history see one shape.
        """
        role = await self._role(principal, workspace_id)
        require_role(role, WRITE_ROLES)

        project = await self._repo.get_project(project_id)
        if not project or project.get("workspace_id") != workspace_id:
            raise HTTPException(404, "Project was not found in this workspace.")

        # One scan is taken before any outbound request is made. A user with no
        # allowance must not be able to make the backend fetch a target, and every
        # failure before the scan is stored gives the scan back.
        consumed = await self._quota.consume(
            principal.id,
            route="url_assessment",
            request_id=request_id,
            workspace_id=workspace_id,
        )

        try:
            from app.assessment import assess_url as run_assessment

            assessment = await asyncio.to_thread(run_assessment, source_url)
            if assessment.error and not assessment.status_code:
                raise HTTPException(400, assessment.error)

            source = await self._repo.create_source(
                {
                    "workspace_id": workspace_id,
                    "project_id": project_id,
                    "kind": "url",
                    "label": (
                        assessment.final_url or assessment.requested_url or source_url
                    )[:120],
                    "storage_path": None,
                    "sha256": None,
                    "size_bytes": assessment.body_bytes,
                    "file_count": 0,
                    "created_by": principal.id,
                }
            )

            limitations = list(assessment.limitations)
            if assessment.error:
                limitations.append(assessment.error)
            coverage = {
                "scanners": {
                    "web_headers": {
                        "status": "ran" if assessment.status_code else "failed",
                        "detail": (
                            f"HTTP {assessment.status_code}; "
                            f"{len(assessment.findings)} header observations"
                            if assessment.status_code
                            else (assessment.error or "The target produced no response.")
                        ),
                    }
                },
                "tool_runs": [],
                "technologies": [],
                "limitations": limitations,
                "requested_url": assessment.requested_url,
                "final_url": assessment.final_url,
            }

            now = utcnow()
            scan = await self._repo.create_scan(
                {
                    "workspace_id": workspace_id,
                    "project_id": project_id,
                    "source_id": source["id"],
                    "user_id": principal.id,
                    "trigger": "manual",
                    "status": "completed",
                    "started_at": now,
                    "completed_at": now,
                    "findings_total": len(assessment.findings),
                    "coverage": coverage,
                },
                [],
            )
        except Exception:
            # Nothing was accepted, so the scan is given back.
            await self._quota.refund(principal.id, consumed["key"])
            raise

        saved = await self._repo.save_findings(scan, assessment.findings)
        evidence_rows = [
            {
                "workspace_id": workspace_id,
                "finding_id": finding["id"],
                "kind": "scanner_output",
                "file_path": finding.get("file_path"),
                "line_start": finding.get("line_start"),
                "snippet": finding.get("redacted_evidence"),
                "metadata": {
                    "scanner": finding.get("scanner"),
                    "rule_id": finding.get("rule_id"),
                    "final_url": assessment.final_url,
                },
            }
            for finding in saved
            if finding.get("redacted_evidence")
        ]
        await self._repo.add_evidence(evidence_rows)

        await self._repo.audit(
            {
                "workspace_id": workspace_id,
                "actor_id": principal.id,
                "action": "assessment.url.completed",
                "entity_type": "scan",
                "entity_id": scan["id"],
                "metadata": {
                    "project_id": project_id,
                    "final_url": assessment.final_url,
                    "status_code": assessment.status_code,
                    "findings": len(saved),
                },
            }
        )

        return {
            "assessment": assessment.as_dict(),
            "scan": scan,
            "findings": saved,
            "source": source,
        }

    # --------------------------------------------------------- github app

    def _github_app(self) -> Any:
        """Configured App or an explicit 503; never a simulated connection."""
        from app.integrations.github import GitHubApp

        app = GitHubApp.from_settings()
        if not app.configured:
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "The GitHub App is not configured on this deployment, so no repository can be read.",
            )
        return app

    async def _github_installation_ids(self, workspace_id: str) -> set[int]:
        rows = await self._repo.list_github_installations(workspace_id)
        return {
            int(row["installation_id"])
            for row in rows
            if row.get("installation_id") is not None
        }

    async def _require_connected_repository(
        self, app: Any, workspace_id: str, owner: str, repo: str
    ) -> int:
        """A repository is only readable when its installation is linked to this workspace."""
        from app.integrations.github import GitHubError

        ids = await self._github_installation_ids(workspace_id)
        if not ids:
            raise HTTPException(
                403,
                "No GitHub App installation is connected to this workspace.",
            )
        try:
            installation_id = await app.installation_for(owner, repo)
        except GitHubError as exc:
            raise HTTPException(exc.status_code, exc.message) from exc
        if installation_id not in ids:
            raise HTTPException(
                403,
                "That repository belongs to a GitHub installation that is not connected to this workspace.",
            )
        return installation_id

    async def list_github_installations(
        self, principal: Principal, *, workspace_id: str
    ) -> list[dict[str, Any]]:
        role = await self._role(principal, workspace_id)
        require_role(role, READ_ROLES)

        rows = await self._repo.list_github_installations(workspace_id)
        return [
            {
                "installation_id": int(row["installation_id"]),
                "account_login": row.get("account_login"),
                "repository_selection": row.get("repository_selection"),
                "created_at": row.get("created_at"),
            }
            for row in rows
        ]

    async def connect_github_installation(
        self, principal: Principal, *, workspace_id: str, installation_id: int
    ) -> dict[str, Any]:
        """Verify the installation with GitHub, then link it to the workspace.

        The id comes from the browser, so it is checked against the App rather
        than trusted: an installation that belongs to another App is refused.
        """
        from app.integrations.github import GitHubError

        role = await self._role(principal, workspace_id)
        require_role(role, ("owner", "admin"))

        app = self._github_app()
        try:
            info = await app.get_installation(installation_id)
        except GitHubError as exc:
            raise HTTPException(exc.status_code, exc.message) from exc

        account = info.get("account") if isinstance(info.get("account"), dict) else {}
        row = await self._repo.save_github_installation(
            {
                "workspace_id": workspace_id,
                "installation_id": int(installation_id),
                "account_login": (account or {}).get("login"),
                "repository_selection": info.get("repository_selection"),
                "permissions": info.get("permissions") or {},
                "revoked_at": None,
            }
        )
        await self._repo.audit(
            {
                "workspace_id": workspace_id,
                "actor_id": principal.id,
                "action": "github.installation.connected",
                "entity_type": "github_installation",
                "entity_id": str(installation_id),
                "metadata": {"account_login": (account or {}).get("login")},
            }
        )
        return {
            "installation_id": int(installation_id),
            "account_login": row.get("account_login"),
            "repository_selection": row.get("repository_selection"),
            "created_at": row.get("created_at"),
        }

    async def disconnect_github_installation(
        self, principal: Principal, *, workspace_id: str, installation_id: int
    ) -> dict[str, Any]:
        role = await self._role(principal, workspace_id)
        require_role(role, ("owner", "admin"))

        await self._repo.revoke_github_installation(workspace_id, int(installation_id))
        await self._repo.audit(
            {
                "workspace_id": workspace_id,
                "actor_id": principal.id,
                "action": "github.installation.disconnected",
                "entity_type": "github_installation",
                "entity_id": str(installation_id),
                "metadata": {},
            }
        )
        return {"installation_id": int(installation_id), "revoked": True}

    async def list_github_repositories(
        self, principal: Principal, *, workspace_id: str
    ) -> dict[str, Any]:
        """Repositories the workspace's own installations can read."""
        from app.integrations.github import GitHubError

        role = await self._role(principal, workspace_id)
        require_role(role, READ_ROLES)

        app = self._github_app()
        rows = await self._repo.list_github_installations(workspace_id)

        repositories: list[dict[str, Any]] = []
        problems: list[dict[str, Any]] = []
        for row in rows:
            installation_id = int(row["installation_id"])
            try:
                found = await app.list_repositories(installation_id)
            except GitHubError as exc:
                # One revoked installation must not blank the whole list.
                problems.append(
                    {"installation_id": installation_id, "detail": exc.message}
                )
                continue
            for repo in found:
                owner = (repo.get("owner") or {}).get("login") or ""
                repositories.append(
                    {
                        "owner": owner,
                        "name": repo.get("name"),
                        "full_name": repo.get("full_name"),
                        "private": bool(repo.get("private")),
                        "default_branch": repo.get("default_branch"),
                        "installation_id": installation_id,
                    }
                )

        return {
            "configured": True,
            "installations": [
                {
                    "installation_id": int(row["installation_id"]),
                    "account_login": row.get("account_login"),
                    "repository_selection": row.get("repository_selection"),
                }
                for row in rows
            ],
            "repositories": repositories,
            "problems": problems,
        }

    async def list_github_branches(
        self, principal: Principal, *, workspace_id: str, owner: str, repo: str
    ) -> dict[str, Any]:
        from app.integrations.github import GitHubError

        role = await self._role(principal, workspace_id)
        require_role(role, READ_ROLES)

        app = self._github_app()
        await self._require_connected_repository(app, workspace_id, owner, repo)
        try:
            branches = await app.list_branches(owner, repo)
        except GitHubError as exc:
            raise HTTPException(exc.status_code, exc.message) from exc
        return {"owner": owner, "repo": repo, "branches": branches}

    async def list_github_commits(
        self,
        principal: Principal,
        *,
        workspace_id: str,
        owner: str,
        repo: str,
        ref: str | None = None,
    ) -> dict[str, Any]:
        from app.integrations.github import GitHubError

        role = await self._role(principal, workspace_id)
        require_role(role, READ_ROLES)

        app = self._github_app()
        await self._require_connected_repository(app, workspace_id, owner, repo)
        try:
            commits = await app.list_commits(owner, repo, ref)
        except GitHubError as exc:
            raise HTTPException(exc.status_code, exc.message) from exc
        return {"owner": owner, "repo": repo, "ref": ref, "commits": commits}

    async def import_github_repository(
        self,
        principal: Principal,
        *,
        workspace_id: str,
        project_id: str,
        owner: str,
        repo: str,
        ref: str | None = None,
        scanners: list[str] | None = None,
        semgrep: dict[str, Any] | None = None,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        """Import a repository archive through the read-only GitHub App.

        Refuses with 503 until the app is actually configured; nothing is
        simulated when credentials are absent.
        """
        role = await self._role(principal, workspace_id)
        require_role(role, WRITE_ROLES)

        kinds, requested = resolve_scanners(scanners, semgrep)

        project = await self._repo.get_project(project_id)
        if not project or project.get("workspace_id") != workspace_id:
            raise HTTPException(404, "Project was not found in this workspace.")

        from app.integrations.github import GitHubApp, GitHubError

        app = GitHubApp.from_settings()
        if not app.configured:
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "The GitHub App is not configured on this deployment, so no repository can be imported.",
            )

        # Pin the import to an exact commit: a ref can move between the request
        # and the download, and every later AutoFix analysis must read the same
        # bytes the scan saw.
        pinned_ref = ref
        commit_sha = ""
        lister = getattr(app, "list_commits", None)
        if lister is not None:
            try:
                commits = await lister(owner, repo, ref, per_page=1)
                if commits:
                    commit_sha = str(commits[0].get("sha") or "")
                    pinned_ref = commit_sha or ref
            except GitHubError:
                # A ref that cannot be listed is left as supplied; the download
                # below is the authoritative read and will surface its own error.
                commit_sha = ""

        try:
            data = await app.download_zipball(owner, repo, pinned_ref)
        except GitHubError as exc:
            raise HTTPException(exc.status_code, exc.message) from exc

        info = inspect_zip(data)
        label = f"{owner}/{repo}" + (f"@{ref}" if ref else "")
        path = store_source(workspace_id, project_id, f"{owner}-{repo}.zip", data)

        source = await self._repo.create_source(
            {
                "workspace_id": workspace_id,
                "project_id": project_id,
                "kind": "github",
                "label": label[:120],
                "storage_path": path,
                "sha256": sha256(data),
                "size_bytes": len(data),
                "file_count": info["file_count"],
                "branch": ref or None,
                "commit_sha": commit_sha or None,
                "metadata": {
                    "owner": owner,
                    "repo": repo,
                    "ref": ref,
                    "commit_sha": commit_sha or None,
                },
                "created_by": principal.id,
            }
        )

        consumed = await self._quota.consume(
            principal.id,
            route="github_import",
            request_id=request_id,
            workspace_id=workspace_id,
        )
        try:
            scan = await self._repo.create_scan(
                {
                    "workspace_id": workspace_id,
                    "project_id": project_id,
                    "source_id": source["id"],
                    "user_id": principal.id,
                    "trigger": "manual",
                    "status": "queued",
                    "findings_total": 0,
                    "coverage": {
                        "scanners": {},
                        "tool_runs": [],
                        "technologies": [],
                        "limitations": [],
                        "requested": requested,
                    },
                },
                kinds,
            )
        except Exception:
            await self._quota.refund(principal.id, consumed["key"])
            raise

        await self._repo.audit(
            {
                "workspace_id": workspace_id,
                "actor_id": principal.id,
                "action": "github.repository.imported",
                "entity_type": "project_source",
                "entity_id": source["id"],
                "metadata": {
                    "repository": label,
                    "bytes": len(data),
                    "files": info["file_count"],
                    "scan_id": scan["id"],
                    "commit_sha": commit_sha or None,
                },
            }
        )

        return {"source": source, "scan": scan}

    async def run_benchmark(
        self,
        principal: Principal,
        *,
        workspace_id: str,
        corpus_version: str = "v1",
        kinds: list[str] | None = None,
    ) -> dict[str, Any]:
        """Execute the corpus with the real registry and store the counts."""
        role = await self._role(principal, workspace_id)
        require_role(role, WRITE_ROLES)

        from app.benchmark import corpus_versions, run_corpus

        if corpus_version not in corpus_versions():
            raise HTTPException(422, f"Unknown corpus version: {corpus_version}")

        if kinds:
            allowed = set(self.capabilities()["scanners"])
            unknown = [kind for kind in kinds if kind not in allowed]
            if unknown:
                raise HTTPException(422, f"Unknown scanner kind: {', '.join(unknown)}")

        result = await asyncio.to_thread(run_corpus, corpus_version, kinds or None)
        row = await self._repo.create_benchmark(result.to_row(workspace_id))

        await self._repo.audit(
            {
                "workspace_id": workspace_id,
                "actor_id": principal.id,
                "action": "benchmark.completed",
                "entity_type": "benchmark_run",
                "entity_id": row["id"],
                "metadata": {
                    "corpus_version": corpus_version,
                    "recall": result.as_dict()["recall"],
                    "false_positives": result.false_positives,
                },
            }
        )
        return {"run": row, "result": result.as_dict()}

    async def list_benchmarks(
        self, principal: Principal, *, workspace_id: str, limit: int = 50
    ) -> dict[str, Any]:
        role = await self._role(principal, workspace_id)
        require_member(role)

        db = SupabaseRest(principal.token)  # RLS scopes the rows
        rows = await db.select(
            "benchmark_runs",
            params={
                "workspace_id": f"eq.{workspace_id}",
                "select": "*",
                "order": "created_at.desc",
                "limit": str(max(1, min(limit, 200))),
            },
        )
        return {"runs": rows}

    async def create_report(
        self,
        principal: Principal,
        *,
        scan_id: str,
        report_type: str,
        version: int = 1,
    ) -> dict[str, Any]:
        """Store report metadata; rendering happens on download from stored rows."""
        if report_type not in ("client", "technical", "executive"):
            raise HTTPException(422, "Report type must be client, technical or executive.")

        scan = await self._repo.get_scan(scan_id)
        if not scan:
            raise HTTPException(404, "Scan was not found.")

        role = await self._role(principal, scan["workspace_id"])
        require_role(role, READ_ROLES)

        db = SupabaseRest(service=True)
        findings = await db.select(
            "findings", params={"scan_id": f"eq.{scan_id}", "select": "*", "limit": "1000"}
        )

        from app.ai.orchestrator import summarize

        counts = summarize(findings)
        coverage = scan.get("coverage") or {}
        limitations = coverage.get("limitations") if isinstance(coverage, dict) else None
        parts = [
            f"{counts['total']} findings stored for this run",
        ]
        if counts["by_severity"]:
            parts.append(
                "severity: "
                + ", ".join(f"{key} {value}" for key, value in sorted(counts["by_severity"].items()))
            )
        scanners = coverage.get("scanners") if isinstance(coverage, dict) else None
        if isinstance(scanners, dict) and scanners:
            parts.append(
                "checks: "
                + ", ".join(
                    f"{name} {info.get('status', 'unknown')}"
                    for name, info in scanners.items()
                )
            )
        if isinstance(limitations, list) and limitations:
            parts.append(f"coverage limitations: {'; '.join(str(item)[:160] for item in limitations[:3])}")

        report = await self._repo.create_report(
            {
                "workspace_id": scan["workspace_id"],
                "project_id": scan["project_id"],
                "scan_id": scan_id,
                "report_type": report_type,
                "version": version,
                "status": "ready",
                "summary": ". ".join(parts)[:2000],
                "generated_by": principal.id,
            }
        )

        await self._repo.audit(
            {
                "workspace_id": scan["workspace_id"],
                "actor_id": principal.id,
                "action": "report.generated",
                "entity_type": "report",
                "entity_id": report["id"],
                "metadata": {"scan_id": scan_id, "report_type": report_type, "version": version},
            }
        )
        return report

    async def list_findings(
        self,
        principal: Principal,
        workspace_id: str,
        *,
        severity: str | None = None,
        status_filter: str | None = None,
        project_id: str | None = None,
        scanner: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        # RLS already scopes these rows to the workspace; the membership read
        # only decides whether the caller may see them. The row read starts
        # before the role is awaited, so the two overlap without relaxing
        # either check: a non-member still gets a 404 and no rows.
        db = SupabaseRest(principal.token)

        params: dict[str, str] = {
            "workspace_id": f"eq.{workspace_id}",
            "select": "*",
            "order": "created_at.desc",
            "limit": str(max(1, min(limit, 500))),
            "offset": str(max(0, offset)),
        }
        if severity:
            params["severity"] = f"eq.{severity}"
        if status_filter:
            params["status"] = f"eq.{status_filter}"
        if project_id:
            params["project_id"] = f"eq.{project_id}"
        if scanner:
            params["scanner"] = f"eq.{scanner}"

        rows_task = asyncio.ensure_future(
            db.select("findings", params=params, count=True)
        )
        role = await self._role(principal, workspace_id)
        require_member(role)

        rows = await rows_task
        # `total` is the exact row count from PostgREST's Content-Range, not the
        # size of the page: a paginated list must not report "50" for 400
        # findings. The count arrives with the same request, so it costs nothing.
        return {
            "findings": rows,
            "total": db.total if db.total is not None else len(rows),
            "limit": limit,
            "offset": offset,
        }

    async def get_finding(
        self, principal: Principal, finding_id: str
    ) -> dict[str, Any]:
        db = SupabaseRest(principal.token)
        rows = await db.select(
            "findings", params={"id": f"eq.{finding_id}", "select": "*", "limit": "1"}
        )
        if not rows:
            raise HTTPException(404, "Finding was not found.")

        evidence = await db.select(
            "finding_evidence",
            params={"finding_id": f"eq.{finding_id}", "select": "*", "limit": "50"},
        )
        return {"finding": rows[0], "evidence": evidence}

    async def scanner_report(
        self, principal: Principal, workspace_id: str, name: str
    ) -> dict[str, Any]:
        """Capability plus the last real executions, scoped by workspace RLS."""
        import json

        if name not in JOB_KINDS:
            raise HTTPException(404, f"No scanner named {name!r} is registered.")

        db = SupabaseRest(principal.token)
        role, jobs = await asyncio.gather(
            self._role(principal, workspace_id),
            db.select(
                "scan_jobs",
                params={
                    "workspace_id": f"eq.{workspace_id}",
                    "kind": f"eq.{name}",
                    "select": "id,scan_id,status,started_at,finished_at,error_message,output_ref",
                    "order": "created_at.desc",
                    "limit": "10",
                },
            ),
        )
        require_member(role)

        scan_ids = sorted({str(job["scan_id"]) for job in jobs if job.get("scan_id")})
        scans: list[dict[str, Any]] = []
        if scan_ids:
            scans = await db.select(
                "scans",
                params={
                    "id": f"in.({','.join(scan_ids)})",
                    "select": "id,status,findings_total,started_at,completed_at,coverage,scanner_versions",
                    "limit": "10",
                },
            )
        by_id = {str(row["id"]): row for row in scans}

        runs: list[dict[str, Any]] = []
        for job in jobs[:5]:
            scan = by_id.get(str(job.get("scan_id"))) or {}
            duration = None
            raw_ref = job.get("output_ref")
            if isinstance(raw_ref, str) and raw_ref.strip().startswith("{"):
                try:
                    duration = json.loads(raw_ref).get("duration_ms")
                except json.JSONDecodeError:
                    duration = None
            runs.append(
                {
                    "scan_id": job.get("scan_id"),
                    "job_status": job.get("status"),
                    "scan_status": scan.get("status"),
                    "findings_total": scan.get("findings_total"),
                    "duration_ms": duration,
                    "started_at": job.get("started_at") or scan.get("started_at"),
                    "finished_at": job.get("finished_at") or scan.get("completed_at"),
                    "error_message": job.get("error_message"),
                }
            )

        return {"scanner": scanner_status(name), "runs": runs}

    def capabilities(self) -> dict[str, Any]:
        return {"scanners": availability()}


def mark_running(repo: ScanRepository, scan_id: str) -> None:
    """Kept for the worker: a scan moves to running on first job claim."""
    return None


__all__ = ["ScanService", "JOB_KINDS", "utcnow"]
