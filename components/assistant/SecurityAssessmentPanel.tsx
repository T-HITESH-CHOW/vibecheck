"use client";

import { useCallback, useEffect, useMemo, useState } from "react";

import { EmptyState, Pill, SetupNotice } from "@/components/app/ui";
import {
  createApiClient,
  newRequestId,
  type AssessmentClassification,
  type AssessmentItem,
  type AssessmentItemStatus,
  type SecurityAssessment,
  type SecurityAssessmentDetail,
} from "@/lib/api/client";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";
import { cn } from "@/lib/cn";

type ProjectOption = { id: string; name: string };
type SourceOption = { id: string; project_id: string; label: string };

const ACTIVE = new Set(["queued", "running", "awaiting_approval"]);

const CLASSIFICATION_META: Record<
  AssessmentClassification,
  { label: string; tone: "live" | "warn" | "muted" | "danger"; blurb: string }
> = {
  scanner_confirmed: {
    label: "Confirmed scanner evidence",
    tone: "danger",
    blurb: "Produced by a scanner and stored with evidence.",
  },
  independently_verified: {
    label: "Verified observation",
    tone: "warn",
    blurb: "Computed from a response this assessment actually received.",
  },
  ai_hypothesis: {
    label: "AI hypothesis",
    tone: "warn",
    blurb: "Model output. Not a vulnerability until a human confirms it.",
  },
  needs_human_verification: {
    label: "Needs human verification",
    tone: "muted",
    blurb: "A review task or question for an analyst.",
  },
  remediated: {
    label: "Remediated",
    tone: "live",
    blurb: "Marked fixed and regression-tested by a human.",
  },
};

const TRIAGE: Array<{ id: AssessmentItemStatus; label: string }> = [
  { id: "accepted", label: "Accept" },
  { id: "dismissed", label: "Dismiss" },
  { id: "remediated", label: "Mark remediated" },
];

function statusTone(status: string) {
  if (status === "completed") return "live" as const;
  if (status === "failed") return "danger" as const;
  if (status === "running" || status === "awaiting_approval") return "warn" as const;
  return "muted" as const;
}

function when(iso: string | null | undefined) {
  if (!iso) return "—";
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
}

/**
 * AI security assessment surface.
 *
 * Everything here is backed by an endpoint: creating an assessment queues a row,
 * cancellation changes its status, approval is required before any validation
 * request is sent, and triage writes an item status. Nothing is simulated.
 */
export function SecurityAssessmentPanel({
  workspaceId,
  projects,
  sources,
  canWrite,
}: {
  workspaceId: string;
  projects: ProjectOption[];
  sources: SourceOption[];
  canWrite: boolean;
}) {
  const api = useCallback(() => createApiClient(getSupabaseBrowserClient()), []);

  const [rows, setRows] = useState<SecurityAssessment[]>([]);
  const [detail, setDetail] = useState<SecurityAssessmentDetail | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const [projectId, setProjectId] = useState(projects[0]?.id ?? "");
  const [sourceId, setSourceId] = useState("");
  const [title, setTitle] = useState("AI security assessment");
  const [aiEnabled, setAiEnabled] = useState(true);
  const [requestValidation, setRequestValidation] = useState(false);
  const [targets, setTargets] = useState("");
  const [paths, setPaths] = useState("/");
  const [statement, setStatement] = useState("");
  const [confirmed, setConfirmed] = useState(false);

  const projectSources = useMemo(
    () => sources.filter((source) => source.project_id === projectId),
    [sources, projectId],
  );

  const loadList = useCallback(async () => {
    const result = await api().securityAssessments(workspaceId, 25);
    if (result.error) {
      setError(result.error.message);
      return;
    }
    setRows(result.data?.assessments ?? []);
    setError(null);
  }, [api, workspaceId]);

  const loadDetail = useCallback(
    async (id: string) => {
      const result = await api().securityAssessment(id);
      if (result.error) {
        setError(result.error.message);
        return;
      }
      if (result.data) setDetail(result.data);
    },
    [api],
  );

  useEffect(() => {
    void loadList();
  }, [loadList]);

  useEffect(() => {
    if (selected) void loadDetail(selected);
  }, [selected, loadDetail]);

  const active = rows.some((row) => ACTIVE.has(row.status));

  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => {
      void loadList();
      if (selected) void loadDetail(selected);
    }, 5000);
    return () => window.clearInterval(timer);
  }, [active, loadList, loadDetail, selected]);

  async function create() {
    if (!canWrite || !projectId) return;
    setBusy("create");
    setNotice(null);
    const result = await api().createSecurityAssessment(workspaceId, {
      project_id: projectId,
      source_id: sourceId || null,
      title,
      ai_enabled: aiEnabled,
      request_validation: requestValidation,
      request_id: newRequestId(),
      scope: {
        targets: targets
          .split(/[\s,]+/)
          .map((entry) => entry.trim())
          .filter(Boolean),
        allowed_paths: paths
          .split(/[\s,]+/)
          .map((entry) => entry.trim())
          .filter(Boolean),
        max_requests: 6,
        timeout_seconds: 5,
      },
      authorization: { statement, confirmed },
    });
    setBusy(null);
    if (result.error) {
      setError(result.error.message);
      return;
    }
    setError(null);
    setNotice(result.data?.validation ?? "Assessment queued.");
    if (result.data) {
      setSelected(result.data.assessment.id);
      await loadList();
    }
  }

  async function act(label: string, run: () => Promise<{ error?: { message: string } | null }>) {
    setBusy(label);
    const result = await run();
    setBusy(null);
    if (result.error) {
      setError(result.error.message);
      return;
    }
    setError(null);
    await loadList();
    if (selected) await loadDetail(selected);
  }

  const current = detail?.assessment;
  const counts = current?.summary?.counts ?? {};
  const profile = current?.summary?.profile;
  const items = detail?.items ?? [];
  const byClassification = items.reduce<Record<string, AssessmentItem[]>>((groups, item) => {
    (groups[item.classification] ??= []).push(item);
    return groups;
  }, {});

  return (
    <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_360px]">
      <div className="space-y-6">
        {error ? <SetupNotice detail={error} /> : null}
        {notice ? (
          <div className="panel px-4 py-3 text-[12.5px] text-fog">{notice}</div>
        ) : null}

        <section className="panel p-4">
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-[160px] flex-1">
              <label className="eyebrow" htmlFor="assessment-project">
                Project
              </label>
              <select
                id="assessment-project"
                className="input mt-1 w-full"
                value={projectId}
                onChange={(event) => {
                  setProjectId(event.target.value);
                  setSourceId("");
                }}
              >
                {projects.length === 0 ? <option value="">No projects</option> : null}
                {projects.map((project) => (
                  <option key={project.id} value={project.id}>
                    {project.name}
                  </option>
                ))}
              </select>
            </div>
            <div className="min-w-[160px] flex-1">
              <label className="eyebrow" htmlFor="assessment-source">
                Source snapshot
              </label>
              <select
                id="assessment-source"
                className="input mt-1 w-full"
                value={sourceId}
                onChange={(event) => setSourceId(event.target.value)}
              >
                <option value="">Latest stored snapshot</option>
                {projectSources.map((source) => (
                  <option key={source.id} value={source.id}>
                    {source.label}
                  </option>
                ))}
              </select>
            </div>
            <div className="min-w-[200px] flex-1">
              <label className="eyebrow" htmlFor="assessment-title">
                Title
              </label>
              <input
                id="assessment-title"
                className="input mt-1 w-full"
                value={title}
                onChange={(event) => setTitle(event.target.value)}
              />
            </div>
          </div>

          <label className="mt-4 flex items-center gap-2 text-[12.5px] text-fog">
            <input
              type="checkbox"
              checked={aiEnabled}
              onChange={(event) => setAiEnabled(event.target.checked)}
            />
            Include model-assisted design review (routed through OmniRoute)
          </label>

          <div className="mt-4 rounded border border-hairline p-3">
            <label className="flex items-center gap-2 text-[12.5px] font-medium text-ink">
              <input
                type="checkbox"
                checked={requestValidation}
                onChange={(event) => setRequestValidation(event.target.checked)}
              />
              Request authorised, non-destructive validation
            </label>
            <p className="mt-1 text-[11.5px] text-ash">
              Only GET/HEAD against allowlisted hosts and paths. A human must approve before any
              request is sent. No payloads, credentials or exploitation.
            </p>
            {requestValidation ? (
              <div className="mt-3 grid gap-3">
                <div>
                  <label className="eyebrow" htmlFor="assessment-targets">
                    Allowlisted targets (scheme and host)
                  </label>
                  <input
                    id="assessment-targets"
                    className="input mt-1 w-full"
                    placeholder="https://app.example.com"
                    value={targets}
                    onChange={(event) => setTargets(event.target.value)}
                  />
                </div>
                <div>
                  <label className="eyebrow" htmlFor="assessment-paths">
                    Allowed path prefixes
                  </label>
                  <input
                    id="assessment-paths"
                    className="input mt-1 w-full"
                    value={paths}
                    onChange={(event) => setPaths(event.target.value)}
                  />
                </div>
                <div>
                  <label className="eyebrow" htmlFor="assessment-statement">
                    Authorisation statement
                  </label>
                  <textarea
                    id="assessment-statement"
                    className="input mt-1 min-h-[64px] w-full"
                    placeholder="I own app.example and authorise this non-destructive review."
                    value={statement}
                    onChange={(event) => setStatement(event.target.value)}
                  />
                  <label className="mt-2 flex items-center gap-2 text-[12px] text-fog">
                    <input
                      type="checkbox"
                      checked={confirmed}
                      onChange={(event) => setConfirmed(event.target.checked)}
                    />
                    I confirm I am authorised to assess these targets.
                  </label>
                </div>
              </div>
            ) : null}
          </div>

          <div className="mt-4 flex items-center gap-3">
            <button
              type="button"
              className="btn btn-primary h-9 px-3"
              disabled={!canWrite || !projectId || busy !== null}
              onClick={() => void create()}
            >
              {busy === "create" ? "Queueing…" : "Start assessment"}
            </button>
            <button
              type="button"
              className="btn btn-outline h-9 px-3"
              onClick={() => void loadList()}
            >
              Refresh
            </button>
            {!canWrite ? (
              <span className="text-[11.5px] text-ash">
                Your role can view assessments but not start them.
              </span>
            ) : null}
          </div>
        </section>

        {rows.length === 0 ? (
          <EmptyState
            title="No assessment has run"
            body="An assessment reads the stored source snapshot, correlates stored scanner findings, and (optionally) asks a routed model for design review. Scanner results are never replaced by AI output."
          />
        ) : null}

        {current ? (
          <>
            <section className="panel p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <p className="eyebrow">Assessment overview</p>
                  <h2 className="mt-1 text-[15px] font-medium text-ink">{current.title}</h2>
                </div>
                <div className="flex items-center gap-2">
                  <Pill tone={statusTone(current.status)}>{current.status}</Pill>
                  {current.status === "awaiting_approval" && canWrite ? (
                    <button
                      type="button"
                      className="btn btn-outline h-8 px-2 text-[11.5px]"
                      disabled={busy !== null}
                      onClick={() =>
                        void act("approve", () => api().approveAssessmentValidation(current.id))
                      }
                    >
                      Approve validation
                    </button>
                  ) : null}
                  {ACTIVE.has(current.status) && canWrite ? (
                    <button
                      type="button"
                      className="btn btn-outline h-8 px-2 text-[11.5px]"
                      disabled={busy !== null}
                      onClick={() =>
                        void act("cancel", () => api().cancelSecurityAssessment(current.id))
                      }
                    >
                      Cancel
                    </button>
                  ) : null}
                </div>
              </div>

              <dl className="mt-3 grid grid-cols-2 gap-3 text-[12px] sm:grid-cols-4">
                <div>
                  <dt className="eyebrow">Progress</dt>
                  <dd className="mt-0.5 text-ink">
                    {current.progress?.percent ?? 0}%
                    <span className="text-ash"> · {current.progress?.stage ?? "—"}</span>
                  </dd>
                </div>
                <div>
                  <dt className="eyebrow">Files</dt>
                  <dd className="mt-0.5 text-ink">{profile?.file_count ?? "—"}</dd>
                </div>
                <div>
                  <dt className="eyebrow">Confirmed evidence</dt>
                  <dd className="mt-0.5 text-ink">{counts.scanner_confirmed ?? 0}</dd>
                </div>
                <div>
                  <dt className="eyebrow">Hypotheses</dt>
                  <dd className="mt-0.5 text-ink">{counts.ai_hypothesis ?? 0}</dd>
                </div>
              </dl>

              {current.error_message ? (
                <p className="mt-3 rounded border border-hairline px-3 py-2 text-[12px] text-danger">
                  {current.error_message}
                </p>
              ) : null}
            </section>

            <section className="panel p-4">
              <p className="eyebrow">Scope and authorisation</p>
              <dl className="mt-2 grid gap-2 text-[12px] sm:grid-cols-2">
                <div>
                  <dt className="text-ash">Targets</dt>
                  <dd className="text-ink">
                    {current.scope?.targets?.length
                      ? current.scope.targets.join(", ")
                      : "Source review only — no target allowlisted"}
                  </dd>
                </div>
                <div>
                  <dt className="text-ash">Paths / limits</dt>
                  <dd className="text-ink">
                    {(current.scope?.allowed_paths ?? []).join(", ") || "/"} ·{" "}
                    {current.scope?.max_requests ?? 0} requests ·{" "}
                    {current.scope?.timeout_seconds ?? 0}s timeout
                  </dd>
                </div>
                <div>
                  <dt className="text-ash">Authorisation</dt>
                  <dd className="text-ink">
                    {current.authorization?.statement
                      ? `${current.authorization.statement} (${current.authorization.confirmed_by ?? "unrecorded"})`
                      : "Not required: no validation requests"}
                  </dd>
                </div>
                <div>
                  <dt className="text-ash">Validation approval</dt>
                  <dd className="text-ink">
                    {current.authorization?.approved
                      ? `Approved by ${current.authorization.approved_by ?? "a reviewer"}`
                      : "Not approved — nothing is sent"}
                  </dd>
                </div>
              </dl>
            </section>

            {profile?.categories?.length ? (
              <section className="panel p-4">
                <p className="eyebrow">Security review categories</p>
                <ul className="mt-2 divide-y divide-hairline">
                  {profile.categories.map((category) => (
                    <li key={category.key} className="py-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[12.5px] text-ink">{category.title}</span>
                        <Pill tone={category.match_count ? "live" : "muted"}>
                          {category.match_count ? `${category.match_count} file(s)` : "no match"}
                        </Pill>
                      </div>
                      <p className="mt-1 text-[11.5px] text-ash">{category.question}</p>
                    </li>
                  ))}
                </ul>
              </section>
            ) : null}

            <section className="panel p-4">
              <p className="eyebrow">Findings and evidence</p>
              {items.length === 0 ? (
                <p className="mt-2 text-[12px] text-ash">No items yet.</p>
              ) : (
                <div className="mt-3 space-y-4">
                  {Object.entries(byClassification).map(([classification, group]) => {
                    const meta =
                      CLASSIFICATION_META[classification as AssessmentClassification] ??
                      CLASSIFICATION_META.needs_human_verification;
                    return (
                      <div key={classification}>
                        <div className="flex items-center gap-2">
                          <Pill tone={meta.tone}>{meta.label}</Pill>
                          <span className="text-[11px] text-ash">{meta.blurb}</span>
                        </div>
                        <ul className="mt-2 space-y-2">
                          {group.map((item) => (
                            <li key={item.id} className="rounded border border-hairline p-3">
                              <div className="flex flex-wrap items-start justify-between gap-2">
                                <div>
                                  <p className="text-[12.5px] font-medium text-ink">{item.title}</p>
                                  <p className="mt-0.5 font-mono text-[10.5px] text-ash">
                                    {item.category} · {item.kind}
                                    {item.confidence ? ` · confidence ${item.confidence}` : ""}
                                    {item.severity ? ` · ${item.severity}` : ""}
                                  </p>
                                </div>
                                <div className="flex items-center gap-2">
                                  <Pill tone={item.status === "remediated" ? "live" : "muted"}>
                                    {item.status}
                                  </Pill>
                                </div>
                              </div>
                              {item.detail ? (
                                <p className="mt-2 whitespace-pre-wrap text-[12px] text-fog">
                                  {item.detail}
                                </p>
                              ) : null}
                              {item.remediation ? (
                                <p className="mt-2 text-[12px] text-fog">
                                  <span className="eyebrow">Remediation</span> {item.remediation}
                                </p>
                              ) : null}
                              {item.file_refs.length || item.finding_refs.length ? (
                                <p className="mt-2 font-mono text-[10.5px] text-ash">
                                  {[...item.file_refs, ...item.finding_refs].slice(0, 6).join(" · ")}
                                </p>
                              ) : null}
                              {canWrite ? (
                                <div className="mt-2 flex flex-wrap gap-2">
                                  {TRIAGE.map((option) => (
                                    <button
                                      key={option.id}
                                      type="button"
                                      className={cn(
                                        "btn btn-outline h-7 px-2 text-[11px]",
                                        item.status === option.id && "opacity-50",
                                      )}
                                      disabled={busy !== null || item.status === option.id}
                                      onClick={() =>
                                        void act(`item-${item.id}`, () =>
                                          api().updateAssessmentItem(
                                            current.id,
                                            item.id,
                                            option.id,
                                          ),
                                        )
                                      }
                                    >
                                      {option.label}
                                    </button>
                                  ))}
                                </div>
                              ) : null}
                            </li>
                          ))}
                        </ul>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>

            {detail?.validations?.length ? (
              <section className="panel p-4">
                <p className="eyebrow">Validation audit log</p>
                <ul className="mt-2 space-y-1 font-mono text-[11px] text-fog">
                  {detail.validations.map((row) => (
                    <li key={row.id}>
                      {row.method} {row.url} → {row.status_code ?? "refused"}
                      {row.allowed ? "" : ` (${row.reason ?? "not allowed"})`}
                    </li>
                  ))}
                </ul>
              </section>
            ) : null}

            {current.summary?.ai ? (
              <section className="panel p-4">
                <p className="eyebrow">Model assistance</p>
                <p className="mt-1 text-[12px] text-fog">
                  {current.summary.ai.status} · {current.summary.ai.completed ?? 0} completed ·{" "}
                  {current.summary.ai.skipped ?? 0} skipped · {current.summary.ai.failed ?? 0} failed
                </p>
                {current.summary.ai.reasons?.length ? (
                  <ul className="mt-2 space-y-1 text-[11.5px] text-ash">
                    {current.summary.ai.reasons.map((reason, index) => (
                      <li key={`${reason.category}-${index}`}>
                        {reason.category}: {reason.reason}
                      </li>
                    ))}
                  </ul>
                ) : null}
                <p className="mt-2 text-[11px] text-ash">
                  {current.summary.note ?? "Model output stays a hypothesis."}
                </p>
              </section>
            ) : null}
          </>
        ) : null}
      </div>

      <aside className="space-y-3">
        <p className="eyebrow">Assessment history</p>
        <ul className="panel divide-y divide-hairline">
          {rows.map((row) => (
            <li key={row.id}>
              <button
                type="button"
                className={cn(
                  "flex w-full flex-col gap-1 px-3 py-2.5 text-left hover:bg-surface-raised",
                  selected === row.id && "bg-surface-raised",
                )}
                onClick={() => setSelected(row.id)}
              >
                <span className="flex items-center justify-between gap-2">
                  <span className="text-[12px] text-ink">{row.title}</span>
                  <Pill tone={statusTone(row.status)}>{row.status}</Pill>
                </span>
                <span className="font-mono text-[10px] text-ash">
                  {when(row.created_at)} · {row.ai_enabled ? "AI review" : "deterministic only"}
                  {row.scope?.request_validation ? " · validation" : ""}
                </span>
              </button>
            </li>
          ))}
        </ul>
      </aside>
    </div>
  );
}
