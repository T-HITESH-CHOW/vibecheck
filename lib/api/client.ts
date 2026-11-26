import type { SupabaseClient } from "@supabase/supabase-js";

import { backendOrigin } from "@/lib/backend/origin";

/** A client-side idempotency key for one assessment submission. */
export function newRequestId(): string {
  const webCrypto = globalThis.crypto;
  if (webCrypto && typeof webCrypto.randomUUID === "function") {
    return webCrypto.randomUUID();
  }
  return `req-${Date.now()}-${Math.random().toString(36).slice(2, 12)}`;
}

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

export interface ScannerCheck {
  name: string;
  status: string;
  detail?: string;
}

export interface ScannerRecord {
  name: string;
  available: boolean;
  version: string;
  healthy: boolean;
  detail: string;
  binary_path: string | null;
  languages: string[];
  checks: ScannerCheck[];
  config: Record<string, unknown>;
}

export interface ScannerRun {
  scan_id: string | null;
  job_status: string | null;
  scan_status: string | null;
  findings_total: number | null;
  duration_ms: number | null;
  started_at: string | null;
  finished_at: string | null;
  error_message: string | null;
}

export type ScanSelection = {
  scanners?: string[];
  /** Idempotency key: a retried submission does not spend a second scan. */
  request_id?: string;
  semgrep?: {
    enabled: boolean;
    depth: "light" | "standard" | "deep";
    timeout_seconds?: number | null;
    exclude?: string[];
    languages?: string[];
  };
};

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

export type AutofixStatus =
  | "blocked"
  | "proposed"
  | "validation_failed"
  | "approved"
  | "rejected"
  | "failed"
  | "pr_created"
  | "pr_closed"
  | "merged"
  | "verification_pending"
  | "verified_resolved"
  | "still_present"
  | "regression_detected"
  | "verification_inconclusive";

export interface AutofixProposalRecord {
  id: string;
  workspace_id: string;
  project_id: string;
  finding_id: string;
  source_id: string | null;
  status: AutofixStatus;
  stage: string | null;
  blocked_reason: string | null;
  repository_owner: string | null;
  repository_repo: string | null;
  base_branch: string | null;
  base_commit_sha: string | null;
  proposal_commit_sha: string | null;
  merged_commit_sha: string | null;
  verification_scan_id: string | null;
  model: string | null;
  confidence: string | null;
  summary: string | null;
  diff: string | null;
  files: Array<{ path: string; additions: number; deletions: number; diff: string }>;
  reasoning: ReasoningResult | null;
  generation: {
    root_cause?: string;
    why_it_fixes?: string;
    tests?: string[];
    regressions?: string[];
    limitations?: string[];
    pinned_revision?: string;
    files_read?: string[];
  } | null;
  rejected_reason: string | null;
  created_at: string;
  updated_at: string;
}

export interface AutofixPatchRecord {
  id: string;
  proposal_id: string;
  file_path: string;
  additions: number;
  deletions: number;
  original_content: string | null;
  patched_content: string | null;
  diff: string;
}

export interface AutofixValidationRecord {
  id: string;
  proposal_id: string;
  check_name: string;
  status: "passed" | "failed" | "not_run";
  detail: string | null;
  created_at: string;
}

export interface AutofixPullRequestRecord {
  id: string;
  proposal_id: string;
  number: number;
  url: string;
  branch: string;
  base: string | null;
  state: string;
  merge_commit_sha: string | null;
  merged_at: string | null;
  created_at: string;
}

export interface ReasoningResult {
  status: "model" | "deterministic" | "unavailable";
  ai_available: boolean;
  model: string | null;
  prompt_version?: string;
  labels: string[];
  sections: {
    plain?: string;
    technical?: string;
    root_cause?: string;
    affected_component?: string;
    impact?: string;
    confidence?: string;
    uncertainty?: string;
    remediation?: string;
    verification?: string;
  };
  evidence_refs?: string[];
  unsupported_refs?: string[];
  limitations?: string[];
  answer?: string;
  highlights?: string[];
  finding_refs?: string[];
  pinned_revision?: string;
}

export interface AutofixDetail {
  proposal: AutofixProposalRecord;
  patches: AutofixPatchRecord[];
  validations: AutofixValidationRecord[];
  pull_request: AutofixPullRequestRecord | null;
  finding: FindingRecord | null;
  approvable: boolean;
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

/**
 * Default ceiling for a backend call.
 *
 * Without it a stalled backend (cold start, dropped connection, a request the
 * server never finishes) leaves the browser waiting forever: the button stays
 * disabled and the user is told nothing. A bounded wait turns that into an
 * honest error they can retry.
 */
const REQUEST_TIMEOUT_MS = 30_000;
/** Generation/download paths legitimately take longer than a lookup. */
const LONG_REQUEST_TIMEOUT_MS = 180_000;

function timeoutSignal(ms: number): AbortSignal | undefined {
  if (typeof AbortSignal === "undefined" || typeof AbortSignal.timeout !== "function") {
    return undefined;
  }
  return AbortSignal.timeout(ms);
}

function timeoutError(ms: number): ApiError {
  return {
    kind: "unavailable",
    message: `The assessment service did not respond within ${Math.round(
      ms / 1000,
    )}s. It may still be starting — try again.`,
  };
}

function isTimeout(error: unknown): boolean {
  return (
    error instanceof DOMException &&
    (error.name === "TimeoutError" || error.name === "AbortError")
  );
}

async function request<T>(
  method: string,
  path: string,
  init: {
    body?: BodyInit | null;
    token: string | null;
    headers?: Record<string, string>;
    timeoutMs?: number;
  },
): Promise<ApiResult<T>> {
  const { origin, problem } = backendOrigin();
  if (!origin) {
    return {
      data: null,
      error: {
        kind: "not_configured",
        message:
          problem ??
          "NEXT_PUBLIC_BACKEND_URL is not set, so no assessment service is reachable.",
      },
    };
  }

  const headers: Record<string, string> = { ...(init.headers ?? {}) };
  if (init.token) headers.Authorization = `Bearer ${init.token}`;
  if (init.body && !(init.body instanceof FormData)) {
    headers["Content-Type"] = "application/json";
  }

  const timeoutMs = init.timeoutMs ?? REQUEST_TIMEOUT_MS;
  let response: Response;
  try {
    response = await fetch(`${origin}${path}`, {
      method,
      headers,
      body: init.body ?? undefined,
      cache: "no-store",
      signal: timeoutSignal(timeoutMs),
    });
  } catch (error) {
    return {
      data: null,
      error: isTimeout(error)
        ? timeoutError(timeoutMs)
        : { kind: "network", message: "Could not reach the assessment service." },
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
  timeoutMs: number = LONG_REQUEST_TIMEOUT_MS,
): Promise<ApiResult<{ blob: Blob; filename: string | null }>> {
  const { origin, problem } = backendOrigin();
  if (!origin) {
    return {
      data: null,
      error: {
        kind: "not_configured",
        message:
          problem ??
          "NEXT_PUBLIC_BACKEND_URL is not set, so no assessment service is reachable.",
      },
    };
  }

  let response: Response;
  try {
    response = await fetch(`${origin}${path}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      cache: "no-store",
      signal: timeoutSignal(timeoutMs),
    });
  } catch (error) {
    return {
      data: null,
      error: isTimeout(error)
        ? timeoutError(timeoutMs)
        : { kind: "network", message: "Could not reach the assessment service." },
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
    init: {
      body?: BodyInit | null;
      headers?: Record<string, string>;
      /** Override the default ceiling for a genuinely long operation. */
      timeoutMs?: number;
    } = {},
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
    /**
     * Workspace AI (OmniRoute) settings.
     *
     * The browser only ever talks to the VibeCheck backend. It never learns the
     * gateway origin or key, and never chooses a model: activation is decided by
     * the server from the reviewed allowlist.
     */
    async workspaceAiStatus(workspaceId: string) {
      return authed<WorkspaceAiStatus>("GET", `/v1/workspaces/${workspaceId}/ai`);
    },
    async workspaceAiUsage(workspaceId: string) {
      return authed<WorkspaceAiUsage>(
        "GET",
        `/v1/workspaces/${workspaceId}/ai/usage`,
      );
    },
    async aiActivate(workspaceId: string, consentVersion: string) {
      return authed<AiActivationResult>(
        "POST",
        `/v1/workspaces/${workspaceId}/ai/activate`,
        {
          body: JSON.stringify({ accepted: true, consent_version: consentVersion }),
        },
      );
    },
    async aiDisable(workspaceId: string) {
      return authed<AiActivationResult>(
        "POST",
        `/v1/workspaces/${workspaceId}/ai/disable`,
        { body: JSON.stringify({}) },
      );
    },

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
      selection: ScanSelection = {},
    ) {
      return authed<{ scan: ScanRecord }>("POST", "/v1/scans", {
        body: JSON.stringify({
          workspace_id: workspaceId,
          project_id: projectId,
          source_id: sourceId,
          trigger,
          ...selection,
        }),
      });
    },

    async scanners() {
      return request<{ scanners: ScannerRecord[] }>("GET", "/v1/scanners", {
        token: null,
      });
    },

    async scanner(name: string) {
      return request<{ scanner: ScannerRecord }>(
        "GET",
        `/v1/scanners/${encodeURIComponent(name)}`,
        { token: null },
      );
    },

    async probeScanner(name: string) {
      return authed<{ scanner: ScannerRecord }>(
        "POST",
        `/v1/scanners/${encodeURIComponent(name)}/probe`,
        { body: JSON.stringify({}) },
      );
    },

    async workspaceScanner(workspaceId: string, name: string) {
      return authed<{ scanner: ScannerRecord; runs: ScannerRun[] }>(
        "GET",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/scanners/${encodeURIComponent(name)}`,
      );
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
      selection: ScanSelection = {},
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
            ...selection,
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
        { body: JSON.stringify({ corpus_version: corpusVersion }), timeoutMs: LONG_REQUEST_TIMEOUT_MS },
      );
    },

    async assessUrl(workspaceId: string, projectId: string, sourceUrl: string) {
      return authed<AssessmentResult>(
        "POST",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/url-assessment`,
        {
          body: JSON.stringify({
            project_id: projectId,
            source_url: sourceUrl,
            request_id: newRequestId(),
          }),
          timeoutMs: LONG_REQUEST_TIMEOUT_MS,
        },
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
        { body: JSON.stringify({ report_type: reportType, version }), timeoutMs: LONG_REQUEST_TIMEOUT_MS },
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
        {
          body: JSON.stringify({
            source_id: sourceId,
            request_id: newRequestId(),
          }),
          timeoutMs: LONG_REQUEST_TIMEOUT_MS,
        },
      );
    },

    /** The caller's free scan allowance, read from the database. */
    async scanAllowance() {
      return authed<{
        quota: {
          limit: number;
          used: number;
          remaining: number;
          locked: boolean;
          reset_at: string | null;
          server_time: string | null;
        };
      }>("GET", "/v1/quota");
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
        { timeoutMs: LONG_REQUEST_TIMEOUT_MS },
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
        {
          body: JSON.stringify({ contract_version_id: contractVersionId ?? null }),
          timeoutMs: LONG_REQUEST_TIMEOUT_MS,
        },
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

    // ---------------------------------------------------------------- V3
    async reasonFinding(findingId: string, allowModel = true) {
      return authed<ReasoningResult & { session?: Record<string, unknown> }>(
        "POST",
        `/v1/findings/${encodeURIComponent(findingId)}/reasoning`,
        { body: JSON.stringify({ allow_model: allowModel }), timeoutMs: LONG_REQUEST_TIMEOUT_MS },
      );
    },

    async latestReasoning(findingId: string) {
      return authed<{ session: Record<string, unknown> | null }>(
        "GET",
        `/v1/findings/${encodeURIComponent(findingId)}/reasoning`,
      );
    },

    async askProject(
      workspaceId: string,
      projectId: string,
      question: string,
      allowModel = true,
    ) {
      return authed<ReasoningResult & { session?: Record<string, unknown> }>(
        "POST",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/projects/${encodeURIComponent(projectId)}/reasoning/ask`,
        { body: JSON.stringify({ question, allow_model: allowModel }), timeoutMs: LONG_REQUEST_TIMEOUT_MS },
      );
    },

    async listAutofix(
      workspaceId: string,
      filters: {
        status?: string;
        projectId?: string;
        severity?: Severity;
        repository?: string;
        since?: string;
      } = {},
    ) {
      const params = new URLSearchParams();
      if (filters.status) params.set("status", filters.status);
      if (filters.projectId) params.set("project_id", filters.projectId);
      if (filters.severity) params.set("severity", filters.severity);
      if (filters.repository) params.set("repository", filters.repository);
      if (filters.since) params.set("since", filters.since);
      const query = params.toString();
      return authed<{
        proposals: AutofixProposalRecord[];
        counts: Record<string, number>;
        pull_requests: AutofixPullRequestRecord[];
      }>(
        "GET",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/autofix${query ? `?${query}` : ""}`,
      );
    },

    async createAutofix(findingId: string, allowModel = true) {
      return authed<AutofixDetail>(
        "POST",
        `/v1/findings/${encodeURIComponent(findingId)}/autofix`,
        { body: JSON.stringify({ allow_model: allowModel }), timeoutMs: LONG_REQUEST_TIMEOUT_MS },
      );
    },

    async getAutofix(proposalId: string) {
      return authed<AutofixDetail>(
        "GET",
        `/v1/autofix/proposals/${encodeURIComponent(proposalId)}`,
      );
    },

    async regenerateAutofix(proposalId: string, allowModel = true) {
      return authed<AutofixDetail>(
        "POST",
        `/v1/autofix/proposals/${encodeURIComponent(proposalId)}/regenerate`,
        { body: JSON.stringify({ allow_model: allowModel }), timeoutMs: LONG_REQUEST_TIMEOUT_MS },
      );
    },

    async rejectAutofix(proposalId: string, reason: string) {
      return authed<AutofixDetail>(
        "POST",
        `/v1/autofix/proposals/${encodeURIComponent(proposalId)}/reject`,
        { body: JSON.stringify({ reason }) },
      );
    },

    async editAutofixPatch(proposalId: string, diff: string, note = "") {
      return authed<AutofixDetail>(
        "PATCH",
        `/v1/autofix/proposals/${encodeURIComponent(proposalId)}/patch`,
        { body: JSON.stringify({ diff, note }) },
      );
    },

    async approveAutofix(proposalId: string) {
      return authed<AutofixDetail>(
        "POST",
        `/v1/autofix/proposals/${encodeURIComponent(proposalId)}/approve`,
        { body: JSON.stringify({ confirm: true }) },
      );
    },

    async verifyAutofix(proposalId: string) {
      return authed<AutofixDetail>(
        "POST",
        `/v1/autofix/proposals/${encodeURIComponent(proposalId)}/verify`,
      );
    },

    async reconcileAutofix(proposalId: string) {
      return authed<AutofixDetail>(
        "POST",
        `/v1/autofix/proposals/${encodeURIComponent(proposalId)}/reconcile`,
      );
    },

    // ------------------------------------------------------------ AI (v4)
    async aiStatus() {
      return authed<AiStatus>("GET", "/v1/ai/status");
    },

    async aiHealth() {
      return authed<AiHealth>("GET", "/v1/ai/health");
    },

    async aiJobs(workspaceId: string, limit = 20) {
      return authed<{ jobs: AiJob[]; limit: number }>(
        "GET",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/ai-jobs?limit=${limit}`,
      );
    },

    async createAiJob(workspaceId: string, findingId: string, task: AiTask) {
      return authed<{ job: AiJob }>(
        "POST",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/findings/${encodeURIComponent(findingId)}/ai-jobs`,
        { body: JSON.stringify({ task }), timeoutMs: LONG_REQUEST_TIMEOUT_MS },
      );
    },

    async cancelAiJob(jobId: string) {
      return authed<{ job: AiJob; cancelled: boolean; detail: string }>(
        "POST",
        `/v1/ai/jobs/${encodeURIComponent(jobId)}/cancel`,
      );
    },

    async aiUsage(workspaceId: string) {
      return authed<AiUsage>(
        "GET",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/ai-usage`,
      );
    },

    // ------------------------------------------------ security assessments (v5)
    async securityAssessments(workspaceId: string, limit = 20) {
      return authed<{ assessments: SecurityAssessment[]; limit: number }>(
        "GET",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/security-assessments?limit=${limit}`,
      );
    },

    async createSecurityAssessment(workspaceId: string, body: SecurityAssessmentCreate) {
      return authed<{ assessment: SecurityAssessment; validation: string }>(
        "POST",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/security-assessments`,
        { body: JSON.stringify(body), timeoutMs: LONG_REQUEST_TIMEOUT_MS },
      );
    },

    async securityAssessment(assessmentId: string) {
      return authed<SecurityAssessmentDetail>(
        "GET",
        `/v1/security-assessments/${encodeURIComponent(assessmentId)}`,
      );
    },

    async cancelSecurityAssessment(assessmentId: string) {
      return authed<{ assessment: SecurityAssessment; cancelled: boolean; detail: string }>(
        "POST",
        `/v1/security-assessments/${encodeURIComponent(assessmentId)}/cancel`,
      );
    },

    async approveAssessmentValidation(assessmentId: string) {
      return authed<{ assessment: SecurityAssessment; approved: boolean }>(
        "POST",
        `/v1/security-assessments/${encodeURIComponent(assessmentId)}/approve-validation`,
      );
    },

    async updateAssessmentItem(
      assessmentId: string,
      itemId: string,
      status: AssessmentItemStatus,
    ) {
      return authed<{ item: AssessmentItem }>(
        "PATCH",
        `/v1/security-assessments/${encodeURIComponent(assessmentId)}/items/${encodeURIComponent(itemId)}`,
        { body: JSON.stringify({ status }) },
      );
    },

    // ------------------------------------------- AI deception security (v6)
    async deceptionStatus() {
      return authed<DeceptionStatus>("GET", "/v1/ai/deception/status");
    },

    async deceptionAssessments(workspaceId: string, limit = 20) {
      return authed<{ assessments: DeceptionAssessment[]; limit: number }>(
        "GET",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/deception-assessments?limit=${limit}`,
      );
    },

    async createDeceptionAssessment(workspaceId: string, body: DeceptionCreateBody) {
      return authed<DeceptionDetail>(
        "POST",
        `/v1/workspaces/${encodeURIComponent(workspaceId)}/deception-assessments`,
        { body: JSON.stringify(body), timeoutMs: LONG_REQUEST_TIMEOUT_MS },
      );
    },

    async deceptionAssessment(assessmentId: string) {
      return authed<DeceptionDetail>(
        "GET",
        `/v1/deception-assessments/${encodeURIComponent(assessmentId)}`,
      );
    },

    async analyseDeceptionAssessment(assessmentId: string) {
      return authed<DeceptionDetail>(
        "POST",
        `/v1/deception-assessments/${encodeURIComponent(assessmentId)}/analyse`,
        { timeoutMs: LONG_REQUEST_TIMEOUT_MS },
      );
    },

    async updateDeceptionItem(
      assessmentId: string,
      itemId: string,
      status: AssessmentItemStatus,
    ) {
      return authed<{ item: DeceptionItem }>(
        "PATCH",
        `/v1/deception-assessments/${encodeURIComponent(assessmentId)}/items/${encodeURIComponent(itemId)}`,
        { body: JSON.stringify({ status }) },
      );
    },
  };
}

export type DeceptionItemOrigin = "deterministic" | "ai";

export interface DeceptionCoverage {
  decoys: number;
  decoys_monitored: number;
  decoys_unmonitored: number;
  controls: number;
  controls_with_evidence: number;
  controls_with_events: number;
  events: number;
  gap_items: number;
  gaps_by_category: Record<string, number>;
  gaps_by_severity: Record<string, number>;
  verified: boolean;
  note: string;
}

export interface DeceptionAssessment {
  id: string;
  workspace_id: string;
  project_id: string;
  title: string;
  status: "reviewed" | "analysing" | "completed" | "failed" | "cancelled";
  environment: string | null;
  scope: Record<string, unknown> | null;
  authorization: Record<string, unknown> | null;
  coverage: DeceptionCoverage | null;
  error_message: string | null;
  requested_by: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface DeceptionItem {
  id: string;
  assessment_id: string;
  workspace_id: string;
  origin: DeceptionItemOrigin;
  category: string;
  kind: string;
  classification: string;
  verification: string | null;
  title: string;
  detail: string | null;
  confidence: string | null;
  severity: string | null;
  evidence_refs: string[] | null;
  remediation: string | null;
  status: AssessmentItemStatus;
  created_at: string;
}

export interface DeceptionSession {
  id: string;
  assessment_id: string;
  workspace_id: string;
  task: string;
  status: "completed" | "skipped" | "failed" | "insufficient_evidence";
  provider: string | null;
  model: string | null;
  latency_ms: number | null;
  prompt_tokens: number | null;
  completion_tokens: number | null;
  summary: string | null;
  detail: string | null;
  labels: string[] | null;
  unsupported_refs: string[] | null;
  routing: Record<string, unknown> | null;
  attempts: Array<Record<string, unknown>> | null;
  created_at: string;
}

export interface DeceptionDetail {
  assessment: DeceptionAssessment;
  items: DeceptionItem[];
  ai_sessions: DeceptionSession[];
  classification_note: string;
  analysis?: { completed: number; skipped: number; failed: number; insufficient: number };
}

export interface DeceptionStatus {
  configured: boolean;
  tasks: Record<string, boolean>;
  ai_ready: boolean;
  providers: string[];
  models: Array<{ provider: string; model: string }>;
  problems: string[];
  detail: string;
  deterministic: boolean;
}

export interface DeceptionCreateBody {
  project_id: string;
  title?: string;
  environment?: string;
  configuration: Record<string, unknown>;
  authorization: { statement: string; confirmed: boolean };
}

export type AiTask =
  | "finding_explanation"
  | "finding_correlation"
  | "code_review"
  | "remediation"
  | "report_generation"
  | "executive_summary";

export interface AiModelView {
  provider: string;
  model: string;
  key: string;
  tasks: string[];
  context_chars: number | null;
  pricing_known: boolean;
  latency: string;
}

export interface AiProviderView {
  name: string;
  base_url: string;
  api_key_set: boolean;
  timeout_seconds: number;
  max_retries: number;
  source: string;
  models: AiModelView[];
}

export interface AiRoutingRow {
  task: string;
  strategy: string;
  available: boolean;
  candidates: Array<{
    provider: string;
    model: string;
    key: string;
    reason: string;
    latency: string;
    pricing_known: boolean;
  }>;
  skipped: Array<{ model: string; reason: string }>;
  problems: string[];
}

export interface AiStatus {
  registry: {
    configured: boolean;
    providers: AiProviderView[];
    models: AiModelView[];
    tasks: Array<{ id: string; title: string }>;
    problems: string[];
  };
  routing: { configured: boolean; tasks: AiRoutingRow[]; problems: string[] };
}

export interface AiHealth {
  providers: Array<{
    provider: string;
    configured: boolean;
    reachable: boolean | null;
    models: string[];
    declared_not_served?: string[];
    served_not_declared?: string[];
    detail: string | null;
  }>;
  problems: string[];
}

export interface AiJob {
  id: string;
  workspace_id: string;
  project_id: string;
  finding_id: string;
  task: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  attempts: number | null;
  provider: string | null;
  model: string | null;
  latency_ms: number | null;
  prompt_tokens: number | null;
  completion_tokens: number | null;
  cost_usd: number | null;
  error_message: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  result: Record<string, unknown> | null;
  routing: Record<string, unknown> | null;
  attempts_log: Array<Record<string, unknown>> | null;
}

export interface AiUsage {
  workspace_id: string;
  totals: {
    jobs: number;
    prompt_tokens: number;
    completion_tokens: number;
    cost_usd: number | null;
    cost_known: boolean;
    latency_ms_avg: number | null;
  };
  by_model: Array<{
    provider: string;
    model: string;
    jobs: number;
    prompt_tokens: number;
    completion_tokens: number;
    cost_usd: number;
    latency_ms_avg: number;
  }>;
  cost_note: string;
}

export type AssessmentItemStatus = "open" | "accepted" | "dismissed" | "verified" | "remediated";

export type AssessmentClassification =
  | "scanner_confirmed"
  | "independently_verified"
  | "ai_hypothesis"
  | "needs_human_verification"
  | "remediated";

export interface AssessmentScope {
  targets: string[];
  allowed_paths: string[];
  max_requests: number;
  timeout_seconds: number;
  request_validation?: boolean;
  approved?: boolean;
}

export interface AssessmentAuthorization {
  statement?: string;
  confirmed?: boolean;
  confirmed_by?: string | null;
  approved?: boolean;
  approved_by?: string | null;
}

export interface SecurityAssessment {
  id: string;
  workspace_id: string;
  project_id: string;
  source_id: string | null;
  title: string;
  status: "queued" | "awaiting_approval" | "running" | "completed" | "failed" | "cancelled";
  ai_enabled: boolean;
  scope: AssessmentScope;
  authorization: AssessmentAuthorization;
  progress: { stage?: string; percent?: number; files?: number; items?: number } | null;
  summary: {
    profile?: {
      source_kind?: string;
      file_count?: number;
      languages?: Record<string, number>;
      frameworks?: Array<{ id: string; name: string; version: string | null }>;
      categories?: Array<{
        key: string;
        title: string;
        question: string;
        match_count: number;
        status: string;
        review_files: string[];
      }>;
      limitations?: string[];
    };
    counts?: Record<string, number>;
    ai?: {
      status: string;
      completed?: number;
      skipped?: number;
      failed?: number;
      items?: number;
      reasons?: Array<{ category: string; reason?: string | null }>;
      calls?: Array<Record<string, unknown>>;
    };
    validation?: { status: string; reason?: string | null; requests?: number; refused?: number };
    findings_considered?: number;
    note?: string;
  } | null;
  error_message: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface AssessmentItem {
  id: string;
  assessment_id: string;
  category: string;
  kind: string;
  classification: AssessmentClassification;
  verification: string | null;
  title: string;
  detail: string | null;
  confidence: string | null;
  severity: string | null;
  evidence_refs: string[];
  file_refs: string[];
  finding_refs: string[];
  remediation: string | null;
  status: AssessmentItemStatus;
  created_at: string;
}

export interface AssessmentValidation {
  id: string;
  method: string;
  url: string;
  status_code: number | null;
  allowed: boolean;
  reason: string | null;
  created_at: string;
}

export interface SecurityAssessmentDetail {
  assessment: SecurityAssessment;
  items: AssessmentItem[];
  validations: AssessmentValidation[];
  classification_note: string;
}

export interface SecurityAssessmentCreate {
  project_id: string;
  source_id?: string | null;
  title?: string;
  ai_enabled?: boolean;
  request_validation?: boolean;
  request_id?: string;
  scope?: {
    targets: string[];
    allowed_paths: string[];
    max_requests: number;
    timeout_seconds: number;
  };
  authorization?: { statement: string; confirmed: boolean; confirmed_by?: string | null };
}

/** Workspace AI status as the backend reports it. Never inferred in the UI. */
export type WorkspaceAiStatusName =
  | "disabled"
  | "activating"
  | "active"
  | "needs_attention"
  | "no_eligible_model"
  | "unavailable";

export interface WorkspaceAiModelRef {
  provider: string;
  model: string;
  key: string;
  capabilities: string[];
  context_chars: number | null;
  free_category: string;
  auth_requirement: string;
  availability: string;
  last_verified_at: string | null;
  approved: boolean;
  notes: string;
}

export interface WorkspaceAiStatus {
  workspace_id: string;
  status: WorkspaceAiStatusName;
  stored_status: string;
  status_reason: string | null;
  consent_required: boolean;
  consent_version: string;
  terms_version: string;
  consent: {
    accepted: boolean;
    version: string | null;
    accepted_at: string | null;
  };
  eligible_models: WorkspaceAiModelRef[];
  eligible_count: number;
  catalogue_size: number;
  rejected_models: Array<{ key: string; reasons: string[] }>;
  active_model: string | null;
  active_provider: string | null;
  last_health_at: string | null;
  last_health_ok: boolean | null;
  last_health_detail: string | null;
  activation_pending: boolean;
  activation_job: { id: string; status: string; stage: string | null } | null;
  limits: {
    daily_requests: number;
    hourly_requests: number;
    concurrent_requests: number;
    max_request_chars: number;
    max_output_tokens: number;
  };
}

export interface WorkspaceAiUsage {
  workspace_id: string;
  today: number;
  last_hour: number;
  daily_limit: number;
  hourly_limit: number;
  remaining_today: number;
  measured: boolean;
  note: string;
}

export interface AiActivationResult {
  status: string;
  detail: string;
  job?: { id: string; status: string } | null;
}

export type ApiClient = ReturnType<typeof createApiClient>;
