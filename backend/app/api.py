"""VibeCheck HTTP API.

Authentication is a Supabase bearer token; authorization is workspace
membership, checked in the service for every object touched.
"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.api_ai import router as ai_router
from app.api_v2 import router as v2_router
from app.api_v3 import router as v3_router
from app.api_v4 import router as v4_router
from app.api_v5 import router as v5_router
from app.api_v6 import router as v6_router
from app.config import settings
from app.db import SupabaseError, close_client
from app.observability import TimingMiddleware
from app.quota import ScanQuota
from app.scanners.health import clear_cache, scanner_status, scanner_statuses
from app.scanners.registry import availability
from app.security import Principal, get_current_user
from app.service import ScanService
from app.storage import ArchiveError
import asyncio
from contextlib import asynccontextmanager


async def _warm_scanner_cache() -> None:
    """Prime the scanner probe cache off the request path.

    The first probe of an installed scanner spawns the binary (~4s for Semgrep),
    and the console reads capabilities on several pages. Warming in the
    background keeps that cost out of the first page load.
    """
    def _warm() -> None:
        from app.omniroute.tools import catalogue

        scanner_statuses()
        catalogue()  # tool versions are probed once and cached too

    try:
        await asyncio.to_thread(_warm)
    except Exception:  # noqa: BLE001 - warming must never fail startup
        pass


@asynccontextmanager
async def lifespan(_: FastAPI):
    warm = asyncio.create_task(_warm_scanner_cache())
    yield
    warm.cancel()
    # Pooled Supabase connections are closed on shutdown instead of leaking.
    await close_client()


app = FastAPI(title="VibeCheck API", version="1.0.0", lifespan=lifespan)

app.include_router(ai_router)
app.include_router(v2_router)
app.include_router(v3_router)
app.include_router(v4_router)
app.include_router(v5_router)
app.include_router(v6_router)

app.add_middleware(TimingMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.frontend_origins),
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


class SemgrepOptions(BaseModel):
    """Validated Semgrep configuration for one assessment."""

    enabled: bool = True
    depth: Literal["light", "standard", "deep"] = "standard"
    timeout_seconds: int | None = Field(default=None, ge=15, le=900)
    exclude: list[str] = Field(default_factory=list, max_length=20)
    languages: list[str] = Field(default_factory=list, max_length=20)


class ScanCreate(BaseModel):
    workspace_id: str = Field(min_length=1, max_length=64)
    project_id: str = Field(min_length=1, max_length=64)
    source_id: str = Field(min_length=1, max_length=64)
    trigger: str = Field(default="manual", pattern=r"^(manual|push|scheduled)$")
    # Client-generated idempotency key: a retried POST with the same value is
    # refused instead of consuming a second scan.
    request_id: str | None = Field(default=None, min_length=8, max_length=64)
    # Omitted means every registry scanner runs, which is the existing
    # behaviour. A list selects the checks this assessment is allowed to claim.
    scanners: list[str] | None = Field(default=None, max_length=10)
    semgrep: SemgrepOptions | None = None


class VerificationCreate(BaseModel):
    source_id: str = Field(min_length=1, max_length=64)
    request_id: str | None = Field(default=None, min_length=8, max_length=64)


class UrlAssessmentCreate(BaseModel):
    project_id: str = Field(min_length=1, max_length=64)
    source_url: str = Field(min_length=4, max_length=2048)
    request_id: str | None = Field(default=None, min_length=8, max_length=64)


class GitHubImportCreate(BaseModel):
    project_id: str = Field(min_length=1, max_length=64)
    owner: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9._-]+$")
    repo: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9._-]+$")
    ref: str | None = Field(default=None, max_length=200, pattern=r"^[A-Za-z0-9._/-]+$")
    scanners: list[str] | None = Field(default=None, max_length=10)
    semgrep: SemgrepOptions | None = None
    request_id: str | None = Field(default=None, min_length=8, max_length=64)


class GitHubInstallationCreate(BaseModel):
    installation_id: int = Field(ge=1)


class BenchmarkCreate(BaseModel):
    corpus_version: str = Field(default="v1", pattern=r"^[a-z0-9._-]{1,32}$")
    kinds: list[str] | None = None


class ReportCreate(BaseModel):
    report_type: Literal["client", "technical", "executive"] = "technical"
    version: int = Field(default=1, ge=1, le=99)


def get_scan_service() -> ScanService:
    """Overridden in tests; a real instance talks to Supabase."""
    return ScanService()


def get_scan_quota() -> ScanQuota:
    """Overridden in tests; the real allowance lives in PostgreSQL."""
    return ScanQuota()


@app.exception_handler(ArchiveError)
async def archive_error(_: Request, exc: ArchiveError) -> JSONResponse:
    return JSONResponse(status_code=400, content={"detail": exc.message, "code": exc.code})


@app.exception_handler(SupabaseError)
async def supabase_error(_: Request, exc: SupabaseError) -> JSONResponse:
    code = 503 if exc.status_code == 503 else 400
    return JSONResponse(status_code=code, content={"detail": exc.message})


@app.get("/health")
async def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "supabase": settings.supabase_configured,
        "service_role": settings.service_configured,
        "omniroute": settings.omniroute_configured,
        "github": bool(settings.github_app_id),
    }


_capabilities_cache: dict[str, Any] = {"at": 0.0, "payload": None}
_CAPABILITIES_TTL_SECONDS = 60


@app.get("/v1/capabilities")
async def capabilities() -> dict[str, Any]:
    """Installed scanners and limits.

    Versions come from the cached probe instead of spawning `<tool> --version`
    on every request (that call took ~3.5s uncached), and the assembled payload
    is reused for a minute because the console reads it on several pages.
    """
    import time

    now = time.monotonic()
    cached = _capabilities_cache["payload"]
    if cached is not None and now - _capabilities_cache["at"] < _CAPABILITIES_TTL_SECONDS:
        return cached

    payload = {
        "scanners": availability(),
        "versions": {
            name: scanner_status(name).get("version", "unknown")
            for name in availability()
        },
        "limits": {
            "max_zip_bytes": settings.max_zip_bytes,
            "max_extracted_bytes": settings.max_extracted_bytes,
            "max_file_count": settings.max_file_count,
            "scanner_timeout_seconds": settings.scanner_timeout_seconds,
        },
    }
    _capabilities_cache.update({"at": now, "payload": payload})
    return payload


@app.get("/v1/scanners")
async def list_scanners() -> dict[str, Any]:
    """Installed scanners, their versions and whether each can actually run."""
    return {"scanners": scanner_statuses()}


@app.get("/v1/scanners/{name}")
async def get_scanner(name: str) -> dict[str, Any]:
    try:
        return {"scanner": scanner_status(name)}
    except KeyError:
        raise HTTPException(404, f"No scanner named {name!r} is registered.") from None


@app.post("/v1/scanners/{name}/probe")
async def probe_scanner(
    name: str,
    principal: Principal = Depends(get_current_user),
) -> dict[str, Any]:
    """Fresh health check, including loading the rule set."""
    if name not in availability():
        raise HTTPException(404, f"No scanner named {name!r} is registered.")
    status = scanner_status(name, deep=True, refresh=True)
    return {"scanner": status, "requested_by": principal.id}


@app.post("/v1/sources", status_code=status.HTTP_201_CREATED)
async def upload_source(
    workspace_id: str = Form(...),
    project_id: str = Form(...),
    file: UploadFile = File(...),
    principal: Principal = Depends(get_current_user),
    service: ScanService = Depends(get_scan_service),
) -> dict[str, Any]:
    data = await file.read()
    source = await service.upload_source(
        principal,
        workspace_id=workspace_id,
        project_id=project_id,
        filename=file.filename or "source.zip",
        data=data,
    )
    return {"source": source}


@app.post("/v1/scans", status_code=status.HTTP_201_CREATED)
async def create_scan(
    body: ScanCreate,
    principal: Principal = Depends(get_current_user),
    service: ScanService = Depends(get_scan_service),
) -> dict[str, Any]:
    scan = await service.create_scan(
        principal,
        workspace_id=body.workspace_id,
        project_id=body.project_id,
        source_id=body.source_id,
        trigger=body.trigger,
        scanners=body.scanners,
        semgrep=body.semgrep.model_dump() if body.semgrep else None,
        request_id=body.request_id,
    )
    return {"scan": scan}


@app.get("/v1/scans/{scan_id}")
async def get_scan(
    scan_id: str,
    principal: Principal = Depends(get_current_user),
) -> dict[str, Any]:
    role = await _role_for_scan(principal, scan_id)
    if not role:
        raise HTTPException(404, "Scan was not found.")

    from app.db import SupabaseRest

    db = SupabaseRest(principal.token)
    rows = await db.select(
        "scans", params={"id": f"eq.{scan_id}", "select": "*", "limit": "1"}
    )
    if not rows:
        raise HTTPException(404, "Scan was not found.")

    jobs = await db.select(
        "scan_jobs",
        params={"scan_id": f"eq.{scan_id}", "select": "*", "order": "kind.asc"},
    )
    return {"scan": rows[0], "jobs": jobs}


@app.get("/v1/quota")
async def scan_allowance(
    principal: Principal = Depends(get_current_user),
    quota: ScanQuota = Depends(get_scan_quota),
) -> dict[str, Any]:
    """The caller's free scan allowance.

    Computed from the database clock, never from a client timestamp, and scoped
    to the verified user id so a workspace switch cannot change the answer.
    """
    return {"quota": await quota.allowance(principal.id)}


@app.post("/v1/scans/{scan_id}/cancel")
async def cancel_scan(
    scan_id: str,
    principal: Principal = Depends(get_current_user),
    service: ScanService = Depends(get_scan_service),
) -> dict[str, Any]:
    return {"scan": await service.cancel_scan(principal, scan_id)}


@app.get("/v1/workspaces/{workspace_id}/scanners/{name}")
async def workspace_scanner(
    workspace_id: str,
    name: str,
    principal: Principal = Depends(get_current_user),
    service: ScanService = Depends(get_scan_service),
) -> dict[str, Any]:
    """Scanner capability plus the last real executions in this workspace."""
    return await service.scanner_report(principal, workspace_id, name)


@app.get("/v1/workspaces/{workspace_id}/findings")
async def list_findings(
    workspace_id: str,
    severity: str | None = Query(None, pattern=r"^(critical|high|medium|low|info)$"),
    status_filter: str | None = Query(None, alias="status"),
    project_id: str | None = Query(None),
    scanner: str | None = Query(None),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    principal: Principal = Depends(get_current_user),
    service: ScanService = Depends(get_scan_service),
) -> dict[str, Any]:
    return await service.list_findings(
        principal,
        workspace_id,
        severity=severity,
        status_filter=status_filter,
        project_id=project_id,
        scanner=scanner,
        limit=limit,
        offset=offset,
    )


@app.get("/v1/findings/{finding_id}")
async def get_finding(
    finding_id: str,
    principal: Principal = Depends(get_current_user),
    service: ScanService = Depends(get_scan_service),
) -> dict[str, Any]:
    return await service.get_finding(principal, finding_id)


@app.post("/v1/findings/{finding_id}/verify", status_code=status.HTTP_201_CREATED)
async def verify_finding(
    finding_id: str,
    body: VerificationCreate,
    principal: Principal = Depends(get_current_user),
    service: ScanService = Depends(get_scan_service),
) -> dict[str, Any]:
    return await service.request_verification(
        principal, finding_id, body.source_id, request_id=body.request_id
    )


WRITE_ROLES = {"owner", "admin", "analyst", "developer"}
READ_ROLES = WRITE_ROLES | {"viewer"}


@app.post("/v1/workspaces/{workspace_id}/url-assessment", status_code=status.HTTP_201_CREATED)
async def assess_website_url(
    workspace_id: str,
    body: UrlAssessmentCreate,
    principal: Principal = Depends(get_current_user),
    service: ScanService = Depends(get_scan_service),
) -> dict[str, Any]:
    """Authorized, read-only assessment of a URL the workspace owns.

    The target is guarded before the request and again on every redirect; the
    caller must hold a write role in the workspace. The result is stored as a
    completed scan so it appears in history, findings and reports.
    """
    return await service.assess_url(
        principal,
        workspace_id=workspace_id,
        project_id=body.project_id,
        source_url=body.source_url,
        request_id=body.request_id,
    )


@app.post("/v1/scans/{scan_id}/reports", status_code=status.HTTP_201_CREATED)
async def create_report(
    scan_id: str,
    body: ReportCreate,
    principal: Principal = Depends(get_current_user),
    service: ScanService = Depends(get_scan_service),
) -> dict[str, Any]:
    """Record that a report snapshot was generated for a scan.

    Rendering stays in `GET /v1/scans/{id}/report`, which builds the document
    from persisted rows only.
    """
    report = await service.create_report(
        principal,
        scan_id=scan_id,
        report_type=body.report_type,
        version=body.version,
    )
    return {"report": report}


@app.get("/v1/integrations/omniroute")
async def omniroute_status(
    principal: Principal = Depends(get_current_user),
) -> dict[str, Any]:
    """Configured is not the same as reachable; this reports both.

    Signed-in only: the probe makes an authenticated outbound request to the
    configured gateway (10s timeout), so an anonymous caller must not be able to
    trigger it repeatedly.
    """
    del principal
    from app.ai.omniroute import OmniRoute

    return await OmniRoute().health()


@app.get("/v1/integrations/github")
async def github_status() -> dict[str, Any]:
    """Honest capability report; never says "connected" without credentials."""
    return {
        "configured": bool(settings.github_app_id and settings.github_private_key),
        "app_slug": settings.github_app_slug or None,
        "webhook_secret_configured": bool(settings.github_webhook_secret),
        "scope": "read-only repository contents",
    }


@app.post("/v1/workspaces/{workspace_id}/integrations/github/import", status_code=status.HTTP_201_CREATED)
async def import_github_repository(
    workspace_id: str,
    body: GitHubImportCreate,
    principal: Principal = Depends(get_current_user),
    service: ScanService = Depends(get_scan_service),
) -> dict[str, Any]:
    return await service.import_github_repository(
        principal,
        workspace_id=workspace_id,
        project_id=body.project_id,
        owner=body.owner,
        repo=body.repo,
        ref=body.ref,
        scanners=body.scanners,
        semgrep=body.semgrep.model_dump() if body.semgrep else None,
        request_id=body.request_id,
    )


@app.get("/v1/workspaces/{workspace_id}/integrations/github/installations")
async def list_github_installations(
    workspace_id: str,
    principal: Principal = Depends(get_current_user),
    service: ScanService = Depends(get_scan_service),
) -> dict[str, Any]:
    installations = await service.list_github_installations(
        principal, workspace_id=workspace_id
    )
    return {"installations": installations}


@app.post(
    "/v1/workspaces/{workspace_id}/integrations/github/installations",
    status_code=status.HTTP_201_CREATED,
)
async def connect_github_installation(
    workspace_id: str,
    body: GitHubInstallationCreate,
    principal: Principal = Depends(get_current_user),
    service: ScanService = Depends(get_scan_service),
) -> dict[str, Any]:
    installation = await service.connect_github_installation(
        principal, workspace_id=workspace_id, installation_id=body.installation_id
    )
    return {"installation": installation}


@app.delete("/v1/workspaces/{workspace_id}/integrations/github/installations/{installation_id}")
async def disconnect_github_installation(
    workspace_id: str,
    installation_id: int,
    principal: Principal = Depends(get_current_user),
    service: ScanService = Depends(get_scan_service),
) -> dict[str, Any]:
    return await service.disconnect_github_installation(
        principal, workspace_id=workspace_id, installation_id=installation_id
    )


@app.get("/v1/workspaces/{workspace_id}/integrations/github/repositories")
async def list_github_repositories(
    workspace_id: str,
    principal: Principal = Depends(get_current_user),
    service: ScanService = Depends(get_scan_service),
) -> dict[str, Any]:
    return await service.list_github_repositories(principal, workspace_id=workspace_id)


@app.get(
    "/v1/workspaces/{workspace_id}/integrations/github/repositories/{owner}/{repo}/branches"
)
async def list_github_branches(
    workspace_id: str,
    owner: str,
    repo: str,
    principal: Principal = Depends(get_current_user),
    service: ScanService = Depends(get_scan_service),
) -> dict[str, Any]:
    return await service.list_github_branches(
        principal, workspace_id=workspace_id, owner=owner, repo=repo
    )


@app.get(
    "/v1/workspaces/{workspace_id}/integrations/github/repositories/{owner}/{repo}/commits"
)
async def list_github_commits(
    workspace_id: str,
    owner: str,
    repo: str,
    ref: str | None = Query(None, max_length=200, pattern=r"^[A-Za-z0-9._/-]+$"),
    principal: Principal = Depends(get_current_user),
    service: ScanService = Depends(get_scan_service),
) -> dict[str, Any]:
    return await service.list_github_commits(
        principal, workspace_id=workspace_id, owner=owner, repo=repo, ref=ref
    )


@app.post("/v1/workspaces/{workspace_id}/benchmarks", status_code=status.HTTP_201_CREATED)
async def run_benchmark(
    workspace_id: str,
    body: BenchmarkCreate,
    principal: Principal = Depends(get_current_user),
    service: ScanService = Depends(get_scan_service),
) -> dict[str, Any]:
    """Score the versioned corpus with the scanners this worker actually has."""
    return await service.run_benchmark(
        principal,
        workspace_id=workspace_id,
        corpus_version=body.corpus_version,
        kinds=body.kinds,
    )


@app.get("/v1/workspaces/{workspace_id}/benchmarks")
async def list_benchmarks(
    workspace_id: str,
    limit: int = Query(50, ge=1, le=200),
    principal: Principal = Depends(get_current_user),
    service: ScanService = Depends(get_scan_service),
) -> dict[str, Any]:
    return await service.list_benchmarks(principal, workspace_id=workspace_id, limit=limit)


@app.get("/v1/scans/{scan_id}/analysis")
async def analyse_scan(
    scan_id: str,
    principal: Principal = Depends(get_current_user),
) -> dict[str, Any]:
    """Correlation derived from stored rows, plus the plan that was available."""
    from app.ai.orchestrator import correlate, summarize
    from app.ai.omniroute import OmniRoute
    from app.db import SupabaseRest
    from app.scanners.registry import availability

    role = await _role_for_scan(principal, scan_id)
    if role not in READ_ROLES:
        raise HTTPException(404, "Scan was not found.")

    db = SupabaseRest(principal.token)
    scans = await db.select("scans", params={"id": f"eq.{scan_id}", "select": "*", "limit": "1"})
    if not scans:
        raise HTTPException(404, "Scan was not found.")
    scan = scans[0]

    findings = await db.select(
        "findings",
        params={
            "scan_id": f"eq.{scan_id}",
            "select": "id,title,severity,scanner,status,rule_id,file_path,confidence",
            "order": "severity.asc",
            "limit": "500",
        },
    )

    plan = await OmniRoute().plan(
        technologies=(scan.get("coverage") or {}).get("technologies", [])
        if isinstance(scan.get("coverage"), dict)
        else [],
        file_count=len(findings),
        has_lockfiles=False,
    )

    return {
        "scan_id": scan_id,
        "summary": summarize(findings),
        "observations": correlate(findings, scan.get("coverage") or {}),
        "plan": plan.as_dict(),
        "tools_available": availability(),
    }


@app.get("/v1/scans/{scan_id}/report")
async def download_report(
    scan_id: str,
    report_type: Literal["client", "technical", "executive"] = Query("technical"),
    output: Literal["json", "html", "pdf"] = Query("json"),
    version: int = Query(1, ge=1, le=99),
    principal: Principal = Depends(get_current_user),
) -> Response:
    """Render a report from stored rows only."""
    from app.db import SupabaseRest
    from app.reports import build_report, render_html, render_json, render_pdf

    role = await _role_for_scan(principal, scan_id)
    if role not in READ_ROLES:
        raise HTTPException(404, "Scan was not found.")

    db = SupabaseRest(principal.token)
    scan_rows = await db.select("scans", params={"id": f"eq.{scan_id}", "select": "*", "limit": "1"})
    if not scan_rows:
        raise HTTPException(404, "Scan was not found.")
    scan = scan_rows[0]

    project_rows = await db.select(
        "projects", params={"id": f"eq.{scan['project_id']}", "select": "*", "limit": "1"}
    )
    workspace_rows = await db.select(
        "workspaces", params={"id": f"eq.{scan['workspace_id']}", "select": "*", "limit": "1"}
    )
    findings = await db.select(
        "findings",
        params={"scan_id": f"eq.{scan_id}", "select": "*", "limit": "1000"},
    )
    evidence_rows = await db.select(
        "finding_evidence",
        params={"workspace_id": f"eq.{scan['workspace_id']}", "select": "*", "limit": "5000"},
    )
    evidence: dict[str, list[dict[str, Any]]] = {}
    for row in evidence_rows:
        evidence.setdefault(row.get("finding_id", ""), []).append(row)

    from app.ai.orchestrator import correlate

    document = build_report(
        report_type=report_type,
        workspace=workspace_rows[0] if workspace_rows else {},
        project=project_rows[0] if project_rows else {},
        scan=scan,
        findings=findings,
        evidence=evidence,
        observations=correlate(findings, scan.get("coverage") or {}),
        version=version,
    )

    if output == "html":
        return Response(content=render_html(document), media_type="text/html; charset=utf-8")
    if output == "pdf":
        return Response(
            content=render_pdf(document),
            media_type="application/pdf",
            headers={"Content-Disposition": f'inline; filename="vibecheck-{scan_id}.pdf"'},
        )
    return Response(content=render_json(document), media_type="application/json")


async def _role_for_scan(principal: Principal, scan_id: str) -> str | None:
    from app.db import SupabaseRest, workspace_role

    db = SupabaseRest(principal.token)
    rows = await db.select(
        "scans", params={"id": f"eq.{scan_id}", "select": "workspace_id", "limit": "1"}
    )
    if not rows:
        return None
    return await workspace_role(principal.token, rows[0]["workspace_id"])
