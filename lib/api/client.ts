import type { SupabaseClient } from "@supabase/supabase-js";

/**
 * Single typed client for the VibeCheck FastAPI backend.
 *
 * - Reads the backend origin from NEXT_PUBLIC_BACKEND_URL (browser) with a
 *   server-side fallback to BACKEND_PUBLIC_URL.
 * - Attaches the current Supabase access token as a bearer token, refreshing it
 *   once if the first attempt returns 401.
 * - Handles JSON and multipart/form-data without ever setting a multipart
 *   boundary by hand.
 * - Never touches the service-role key: this module is browser-safe.
 */

export type GitHubInstallation = {
  installation_id: number;
  account_login: string | null;
  repository_selection: string | null;
  created_at?: string;
};

export type GitHubRepository = {
  owner: string;
  name: string;
  full_name: string;
  private: boolean;
  default_branch: string | null;
  installation_id: number;
};

export type GitHubBranch = { name: string; sha: string; protected: boolean };

export type GitHubCommit = {
  sha: string;
  message: string;
  author: string;
  date: string;
};

export type ApiErrorKind =
  | "not_configured"
  | "network"
  | "unauthorized"
  | "forbidden"
  | "not_found"
  | "conflict"
  | "server"
  | "unavailable"
  | "invalid";

export type ApiError = {
  kind: ApiErrorKind;
  message: string;
  status?: number;
};

export type ApiResult<T> = { data: T; error: null } | { data: null; error: ApiError };

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "low" | "medium" | "high";

export type ScanStatus =
  | "queued"
  | "running"
  | "completed"
  | "failed"
  | "cancelled";

export type FindingStatus =
  | "open"
  | "triaged"
  | "under_review"
  | "fix_proposed"
  | "ready_for_verification"
  | "fixed"
  | "verified"
  | "still_present"
  | "unable_to_verify"
  | "accepted_risk"
  | "false_positive";

export interface ScanRecord {
  id: string;
  workspace_id: string;
  project_id: string;
  source_id: string | null;
  status: ScanStatus;
  trigger: string;
  findings_total: number | null;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
  coverage: Record<string, unknown> | null;
}

export interface ScanJob {
  id: string;
  scan_id: string;
  kind: string;
  status: string;
  attempts: number | null;
  error_message: string | null;
  started_at: string | null;
  finished_at: string | null;
}

export interface SourceRecord {
  id: string;
  workspace_id: string;
  project_id: string;
  kind: string;
  label: string | null;
  size_bytes: number | null;
  file_count: number | null;
  sha256: string | null;
  created_at: string;
}

export interface FindingRecord {
  id: string;
  workspace_id: string;
  project_id: string;
  scan_id: string | null;
  severity: Severity;
  status: FindingStatus;
  category: string;
  title: string;
  description: string | null;
  file_path: string | null;
  line_start: number | null;
  line_end: number | null;
  rule_id: string | null;
  scanner: string;
  confidence: Confidence;
  remediation: string | null;
  redacted_evidence: string | null;
  verified_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface FindingsPage {
  findings: FindingRecord[];
  total: number;
  limit: number;
  offset: number;
}

export interface AssessmentRecord {
  requested_url: string;
  final_url: string | null;
  status_code: number | null;
  headers: Record<string, string>;
  redirects: string[];
  body_bytes: number;
  error: string | null;
  limitations: string[];
}

export interface AssessmentResult {
  assessment: AssessmentRecord;
  scan: ScanRecord;
  findings: FindingRecord[];
  source: SourceRecord;
}

export type Observation = {
  kind: "cluster" | "coverage_gap" | "exposure_chain" | string;
  title: string;
  body: string;
  finding_ids?: string[];
};

export interface ScanAnalysis {
  scan_id: string;
  summary: {
    total: number;
    by_severity: Record<string, number>;
    by_scanner: Record<string, number>;
  };
  observations: Observation[];
  plan: {
    steps: Array<{ tool: string; reason: string; required: boolean }>;
    source: string;
    rejected: string[];
    notes: string;
  };
  tools_available: Record<string, boolean>;
}

export interface ReportRecord {
  id: string;
  workspace_id: string;
  project_id: string;
  scan_id: string | null;
  report_type: "client" | "technical" | "executive";
  version: number;
  status: string;
  summary: string | null;
  created_at: string;
}

export type ReportOutput = "json" | "html" | "pdf";

export interface Capabilities {
  scanners: Record<string, unknown>;
  limits: Record<string, number>;
  [key: string]: unknown;
}

export type RequirementSeverity = "critical" | "high" | "medium" | "low";

export interface ContractRequirementInput {
  key: string;
  category: string;
  title: string;
  statement: string;
  severity: RequirementSeverity;
  component_globs: string[];
  scenario?: string;
}

export interface SecurityContract {
  id: string;
  workspace_id: string;
  project_id: string | null;
  name: string;
  description: string | null;
  status: string;
  current_version: number;
  created_at: string;
}

export interface ContractVersion {
  id: string;
  contract_id: string;
  version: number;
  status: string;
  requirements_count: number;
  approved_at: string | null;
  created_at: string;
}

export interface RequirementRow {
  id: string;
  key: string;
  category: string;
  title: string;
  statement: string;
  severity: string;
  component_globs: string[] | null;
  scenario: string | null;
}

export interface OmniTool {
  id: string;
  name: string;
  purpose: string;
  assessment_types: string[];
  permissions: string[];
  frameworks: string[];
  available: boolean;
  unavailable_reason: string | null;
  execution_status: string;
  version: string;
  needs_source: boolean;
}

export interface PlanStepRecord {
  id: string;
  tool: string;
  category: string;
  reason: string;
  required: boolean;
  depends_on: string[];
  available: boolean;
}

export interface PlanRecord {
  id: string;
  workspace_id: string;
  project_id: string;
  status: string;
  source: string;
  objective: string;
  created_at: string;
  contract_version_id: string | null;
  plan: { steps?: PlanStepRecord[]; notes?: string[]; unsupported?: Array<{ category: string }> };
}

export interface VerificationRunRecord {
  id: string;
  workspace_id: string;
  project_id: string;
  contract_version_id: string | null;
  kind: string;
  status: string;
  fixture_version: string | null;
  summary: { total?: number; passed?: number; failed?: number; headline?: string } | null;
  created_at: string;
  completed_at: string | null;
}

export interface VerificationDecision {
  requirement_key: string;
  state: string;
  reason: string;
  evidence?: Array<Record<string, unknown>>;
}

export interface ExecutionRecordRow {
  id: string;
  step_id: string;
  tool: string;
  status: string;
  attempts: number | null;
  duration_ms: number | null;
  detail: string | null;
  created_at: string;
}

function backendOrigin(): string {
  const raw =
    process.env.NEXT_PUBLIC_BACKEND_URL ??
    process.env.BACKEND_PUBLIC_URL ??
    "";
  return raw.replace(/\/+$/, "");
}

async function accessToken(supabase: SupabaseClient): Promise<string | null> {
  const { data, error } = await supabase.auth.getSession();
  if (error) return null;
  return data.session?.access_token ?? null;
}

function classify(status: number, detail: string | null): ApiError {
  if (status === 401) return { kind: "unauthorized", message: "Session expired. Sign in again.", status };
  if (status === 403) return { kind: "forbidden", message: detail ?? "Your role does not allow this.", status };
  if (status === 404) return { kind: "not_found", message: detail ?? "Not found.", status };
  if (status === 409) return { kind: "conflict", message: detail ?? "The resource is in a conflicting state.", status };
  if (status === 422 || status === 400) return { kind: "invalid", message: detail ?? "The request was rejected.", status };
  if (status === 503) return { kind: "unavailable", message: detail ?? "The assessment service is unavailable.", status };
  if (status >= 500) return { kind: "server", message: detail ?? "The backend returned a server error.", status };
  return { kind: "invalid", message: detail ?? `Request failed (${status}).`, status };
}

async function request<T>(
  method: string,
  path: string,
  init: { body?: BodyInit | null; token: string | null; headers?: Record<string, string> },
): Promise<ApiResult<T>> {
  const origin = backendOrigin();
  if (!origin) {
    return {
      data: null,
      error: {
        kind: "not_configured",
        message: "NEXT_PUBLIC_BACKEND_URL is not set, so no assessment service is reachable.",
      },
    };
  }

  const headers: Record<string, string> = { ...(init.headers ?? {}) };
  if (init.token) headers.Authorization = `Bearer ${init.token}`;
  if (init.body && !(init.body instanceof FormData)) {
    headers["Content-Type"] = "application/json";
  }

  let response: Response;
  try {
    response = await fetch(`${origin}${path}`, {
      method,
      headers,
      body: init.body ?? undefined,
      cache: "no-store",
    });
  } catch {
    return {
      data: null,
      error: { kind: "network", message: "Could not reach the assessment service." },
    };
  }

  const text = await response.text();

  if (!response.ok) {
    let detail: string | null = null;
    try {
      const parsed = JSON.parse(text) as { detail?: unknown };
      if (typeof parsed.detail === "string") detail = parsed.detail;
      else if (parsed.detail) detail = JSON.stringify(parsed.detail).slice(0, 600);
    } catch {
      detail = text.slice(0, 200) || null;
    }
    return { data: null, error: classify(response.status, detail) };
  }

  if (!text) return { data: {} as T, error: null };

  try {
    return { data: JSON.parse(text) as T, error: null };
  } catch {
    return {
      data: null,
      error: { kind: "server", message: "The backend returned a non-JSON response." },
    };
  }
}

/** Binary/text download that skips JSON parsing and keeps the HTTP status. */
async function requestBlob(
  path: string,
  token: string | null,
): Promise<ApiResult<{ blob: Blob; filename: string | null }>> {
  const origin = backendOrigin();
  if (!origin) {
    return {
      data: null,
      error: {
        kind: "not_configured",
        message: "NEXT_PUBLIC_BACKEND_URL is not set, so no assessment service is reachable.",
      },
    };
  }

  let response: Response;
  try {
    response = await fetch(`${origin}${path}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      cache: "no-store",
    });
  } catch {
    return {
      data: null,
      error: { kind: "network", message: "Could not reach the assessment service." },
    };
  }

  if (!response.ok) {
    const text = await response.text();
    let detail: string | null = null;
    try {
      const parsed = JSON.parse(text) as { detail?: unknown };
      if (typeof parsed.detail === "string") detail = parsed.detail;
      else if (parsed.detail) detail = JSON.stringify(parsed.detail).slice(0, 600);
    } catch {
      detail = text.slice(0, 200) || null;
    }
    return { data: null, error: classify(response.status, detail) };
  }

  const disposition = response.headers.get("content-disposition") ?? "";
  const match = /filename="?([^";]+)"?/.exec(disposition);

  return {
    data: { blob: await response.blob(), filename: match?.[1] ?? null },
    error: null,
  };
}

export function createApiClient(supabase: SupabaseClient) {
  async function authed<T>(
    method: string,
    path: string,
    init: { body?: BodyInit | null; headers?: Record<string, string> } = {},
  ): Promise<ApiResult<T>> {
    let token = await accessToken(supabase);
    let result = await request<T>(method, path, { ...init, token });

    if (result.error?.kind === "unauthorized") {
      // One refresh attempt: the access token may simply have expired.
      const { data, error } = await supabase.auth.refreshSession();
      if (!error && data.session) {
        token = data.session.access_token;
        result = await request<T>(method, path, { ...init, token });
      }
    }

    return result;
  }

  return {
    async health() {
      return request<{ status: string }>("GET", "/health", { token: null });
    },

    async capabilities() {
      return request<Capabilities>("GET", "/v1/capabilities", { token: null });
    },

    async uploadSource(workspaceId: string, projectId: string, file: File) {
      const form = new FormData();
      form.append("workspace_id", workspaceId);
      form.append("project_id", projectId);
      form.append("file", file);
      return authed<{ source: SourceRecord }>("POST", "/v1/sources", { body: form });
    },

    async createScan(
      workspaceId: string,
      projectId: string,
      sourceId: string,
      trigger: "manual" | "push" | "scheduled" = "manual",
    ) {
      return authed<{ scan: ScanRecord }>("POST", "/v1/scans", {
        body: JSON.stringify({
          workspace_id: workspaceId,
          project_id: projectId,
          source_id: sourceId,
          trigger,
        }),
      });
    },

    async getScan(scanId: string) {
      return authed<{ scan: ScanRecord; jobs: ScanJob[] }>(
        "GET",
        `/v1/scans/${encodeURIComponent(scanId)}`,
      );
    },

    async cancelScan(scanId: string) {
      return authed<{ scan: ScanRecord }>(
        "POST",
        `/v1/scans/${encodeURIComponent(scanId)}/cancel`,
      );
    },

    async listFindings(
      workspaceId: string,
      filters: {
        severity?: Severity;
        status?: FindingStatus;
        projectId?: string;
        scanner?: string;
        limit?: number;
        offset?: number;
      } = {},
    ) {
      const params = new URLSearchParams();
      if (filters.severity) params.set("severity", filters.severity);
      if (filters.status) params.set("status", filters.status);
      if (filters.projectId) params.set("project_id", filters.projectId);
      if (filters.scanner) params.set("scanner", filters.scanner);
      if (filters.limit) params.set("limit", String(filters.limit));
      if (filters.offset) params.set("offset", String(filters.offset));
      const query = params.toString();
      return authed<FindingsPage>(
        "GET",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/findings${query ? `?${query}` : ""}`,
      );
    },

    async getFinding(findingId: string) {
      return authed<{
        finding: FindingRecord;
        evidence: Array<Record<string, unknown>>;
      }>("GET", `/v1/findings/${encodeURIComponent(findingId)}`);
    },

    async importGitHubRepository(
      workspaceId: string,
      projectId: string,
      owner: string,
      repo: string,
      ref?: string,
    ) {
      return authed<{ source: SourceRecord; scan: ScanRecord }>(
        "POST",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/integrations/github/import`,
        {
          body: JSON.stringify({
            project_id: projectId,
            owner,
            repo,
            ref: ref?.trim() ? ref.trim() : undefined,
          }),
        },
      );
    },

    async listGitHubInstallations(workspaceId: string) {
      return authed<{ installations: GitHubInstallation[] }>(
        "GET",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/integrations/github/installations`,
      );
    },

    async connectGitHubInstallation(workspaceId: string, installationId: number) {
      return authed<{ installation: GitHubInstallation }>(
        "POST",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/integrations/github/installations`,
        { body: JSON.stringify({ installation_id: installationId }) },
      );
    },

    async disconnectGitHubInstallation(workspaceId: string, installationId: number) {
      return authed<{ installation_id: number; revoked: boolean }>(
        "DELETE",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/integrations/github/installations/${installationId}`,
      );
    },

    async listGitHubRepositories(workspaceId: string) {
      return authed<{
        configured: boolean;
        installations: GitHubInstallation[];
        repositories: GitHubRepository[];
        problems: Array<{ installation_id: number; detail: string }>;
      }>(
        "GET",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/integrations/github/repositories`,
      );
    },

    async listGitHubBranches(workspaceId: string, owner: string, repo: string) {
      return authed<{ owner: string; repo: string; branches: GitHubBranch[] }>(
        "GET",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/integrations/github/repositories/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/branches`,
      );
    },

    async listGitHubCommits(
      workspaceId: string,
      owner: string,
      repo: string,
      ref?: string,
    ) {
      const query = ref ? `?ref=${encodeURIComponent(ref)}` : "";
      return authed<{
        owner: string;
        repo: string;
        ref: string | null;
        commits: GitHubCommit[];
      }>(
        "GET",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/integrations/github/repositories/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/commits${query}`,
      );
    },

    async runBenchmark(workspaceId: string, corpusVersion = "v1") {
      return authed<{ run: Record<string, unknown>; result: Record<string, unknown> }>(
        "POST",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/benchmarks`,
        { body: JSON.stringify({ corpus_version: corpusVersion }) },
      );
    },

    async assessUrl(workspaceId: string, projectId: string, sourceUrl: string) {
      return authed<AssessmentResult>(
        "POST",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/url-assessment`,
        { body: JSON.stringify({ project_id: projectId, source_url: sourceUrl }) },
      );
    },

    async getAnalysis(scanId: string) {
      return authed<ScanAnalysis>(
        "GET",
        `/v1/scans/${encodeURIComponent(scanId)}/analysis`,
      );
    },

    async createReport(
      scanId: string,
      reportType: "client" | "technical" | "executive",
      version = 1,
    ) {
      return authed<{ report: ReportRecord }>(
        "POST",
        `/v1/scans/${encodeURIComponent(scanId)}/reports`,
        { body: JSON.stringify({ report_type: reportType, version }) },
      );
    },

    async downloadReport(
      scanId: string,
      options: {
        reportType?: "client" | "technical" | "executive";
        output?: ReportOutput;
        version?: number;
      } = {},
    ) {
      const params = new URLSearchParams({
        report_type: options.reportType ?? "technical",
        output: options.output ?? "json",
        version: String(options.version ?? 1),
      });
      const path = `/v1/scans/${encodeURIComponent(scanId)}/report?${params.toString()}`;

      let token = await accessToken(supabase);
      let result = await requestBlob(path, token);

      if (result.error?.kind === "unauthorized") {
        const { data, error } = await supabase.auth.refreshSession();
        if (!error && data.session) {
          token = data.session.access_token;
          result = await requestBlob(path, token);
        }
      }

      return result;
    },

    async requestVerification(findingId: string, sourceId: string) {
      return authed<{ scan: ScanRecord; verification_run: Record<string, unknown> }>(
        "POST",
        `/v1/findings/${encodeURIComponent(findingId)}/verify`,
        { body: JSON.stringify({ source_id: sourceId }) },
      );
    },

    // ---------------------------------------------------------------- V2
    async tools() {
      return request<{ tools: OmniTool[] }>("GET", "/v1/omniroute/tools", { token: null });
    },

    async listContracts(workspaceId: string) {
      return authed<{ contracts: SecurityContract[] }>(
        "GET",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/contracts`,
      );
    },

    async getContract(contractId: string) {
      return authed<{
        contract: SecurityContract;
        versions: ContractVersion[];
        requirements: RequirementRow[];
      }>("GET", `/v1/contracts/${encodeURIComponent(contractId)}`);
    },

    async createContract(
      workspaceId: string,
      payload: {
        project_id?: string | null;
        name: string;
        description: string;
        requirements: ContractRequirementInput[];
      },
    ) {
      return authed<{ contract: SecurityContract; version: ContractVersion }>(
        "POST",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/contracts`,
        { body: JSON.stringify(payload) },
      );
    },

    async createContractVersion(contractId: string) {
      return authed<{ version: ContractVersion }>(
        "POST",
        `/v1/contracts/${encodeURIComponent(contractId)}/versions`,
        { body: JSON.stringify({}) },
      );
    },

    async approveContractVersion(contractId: string, versionId: string) {
      return authed<{ version: ContractVersion }>(
        "POST",
        `/v1/contracts/${encodeURIComponent(contractId)}/versions/${encodeURIComponent(versionId)}/approve`,
      );
    },

    async createPlan(
      workspaceId: string,
      payload: {
        project_id: string;
        objective: string;
        contract_version_id?: string | null;
        changed_files: string[];
        allow_model: boolean;
      },
    ) {
      return authed<{ plan: PlanRecord; steps: PlanStepRecord[] }>(
        "POST",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/plans`,
        { body: JSON.stringify(payload) },
      );
    },

    async getPlan(planId: string) {
      return authed<{ plan: PlanRecord; executions: ExecutionRecordRow[] }>(
        "GET",
        `/v1/plans/${encodeURIComponent(planId)}`,
      );
    },

    async executePlan(planId: string) {
      return authed<{ plan_id: string; status: string; executions: Array<Record<string, unknown>> }>(
        "POST",
        `/v1/plans/${encodeURIComponent(planId)}/execute`,
      );
    },

    async runTenantIsolation(workspaceId: string, projectId: string, contractVersionId?: string) {
      return authed<{
        run: VerificationRunRecord;
        results: Array<Record<string, unknown>>;
        decisions: VerificationDecision[];
        overall: { state: string; reason: string };
        receipt: { id: string } | null;
      }>(
        "POST",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/projects/${encodeURIComponent(projectId)}/verification/tenant-isolation`,
        { body: JSON.stringify({ contract_version_id: contractVersionId ?? null }) },
      );
    },

    async listVerification(workspaceId: string, projectId?: string) {
      const query = projectId ? `?project_id=${encodeURIComponent(projectId)}` : "";
      return authed<{ runs: VerificationRunRecord[] }>(
        "GET",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/verification${query}`,
      );
    },

    async getVerification(runId: string) {
      return authed<{
        run: VerificationRunRecord;
        results: Array<Record<string, unknown>>;
        receipt: { id: string; payload: Record<string, unknown> } | null;
      }>("GET", `/v1/verification/runs/${encodeURIComponent(runId)}`);
    },

    async downloadReceipt(runId: string, output: ReportOutput = "json") {
      const path = `/v1/verification/runs/${encodeURIComponent(runId)}/receipt?output=${output}`;
      let token = await accessToken(supabase);
      let result = await requestBlob(path, token);
      if (result.error?.kind === "unauthorized") {
        const { data, error } = await supabase.auth.refreshSession();
        if (!error && data.session) {
          result = await requestBlob(path, data.session.access_token);
        }
      }
      return result;
    },

    async evidence(workspaceId: string) {
      return authed<{
        plans: PlanRecord[];
        executions: ExecutionRecordRow[];
        verification_runs: VerificationRunRecord[];
        verification_results: Array<Record<string, unknown>>;
        receipts: Array<{ id: string; verification_run_id: string | null; created_at: string }>;
      }>("GET", `/v1/workspaces/${encodeURIComponent(workspaceId)}/evidence`);
    },

    async projectFrameworks(projectId: string) {
      return authed<{
        project_id: string;
        detected_from: string;
        frameworks: Array<{
          id: string;
          name: string;
          version: string | null;
          confidence: string;
          supported_checks: string[];
          unsupported: string[];
        }>;
      }>("GET", `/v1/projects/${encodeURIComponent(projectId)}/frameworks`);
    },

    async githubEvents(workspaceId: string, projectId?: string) {
      const query = projectId ? `?project_id=${encodeURIComponent(projectId)}` : "";
      return authed<{ events: Array<Record<string, unknown>> }>(
        "GET",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/github/events${query}`,
      );
    },
  };
}

export type ApiClient = ReturnType<typeof createApiClient>;
