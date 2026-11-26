"use client";

import { useCallback, useEffect, useMemo, useState } from "react";

import { EmptyState, Pill, SetupNotice } from "@/components/app/ui";
import {
  createApiClient,
  type AssessmentItemStatus,
  type DeceptionAssessment,
  type DeceptionDetail,
  type DeceptionItem,
  type DeceptionStatus,
} from "@/lib/api/client";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

type ProjectOption = { id: string; name: string };

const EXAMPLE = {
  environment: "staging lab",
  decoys: [
    {
      id: "decoy-admin",
      name: "Fake admin console",
      asset: "https://admin.lab.example",
      kind: "fake_admin",
      exposed: true,
      documented: false,
      monitoring: ["ctl-waf"],
    },
    {
      id: "decoy-ssh",
      name: "SSH tarpit",
      asset: "ssh://tarpit.lab.example:2222",
      kind: "tarpit",
      monitoring: [],
    },
  ],
  controls: [
    { id: "ctl-waf", name: "WAF alerts", kind: "alerting" },
    { id: "ctl-siem", name: "SIEM pipeline", kind: "siem", evidence_ref: "ev-123" },
  ],
  events: [{ control_id: "ctl-siem", decoy_id: "decoy-ssh", summary: "port sweep" }],
};

const GROUP_TITLES: Record<string, string> = {
  deception_configuration: "Deception configuration review",
  detection_coverage: "Detection coverage",
  deception_ai_interpretation: "AI interpretation (hypotheses)",
};

const GROUP_ORDER = ["deception_configuration", "detection_coverage", "deception_ai_interpretation"];

const SEVERITY_TONE: Record<string, "live" | "warn" | "danger" | "muted"> = {
  critical: "danger",
  high: "danger",
  medium: "warn",
  low: "muted",
  info: "muted",
};

const TRIAGE: Array<{ id: AssessmentItemStatus; label: string }> = [
  { id: "accepted", label: "Accept" },
  { id: "dismissed", label: "Dismiss" },
  { id: "remediated", label: "Mark remediated" },
];

function when(iso: string | null | undefined) {
  if (!iso) return "—";
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
}

function statusTone(status: string) {
  if (status === "completed") return "live" as const;
  if (status === "failed" || status === "cancelled") return "danger" as const;
  if (status === "analysing") return "warn" as const;
  return "muted" as const;
}

export function DeceptionPanel({
  workspaceId,
  projects,
  canWrite,
}: {
  workspaceId: string;
  projects: ProjectOption[];
  canWrite: boolean;
}) {
  const api = useCallback(() => createApiClient(getSupabaseBrowserClient()), []);

  const [rows, setRows] = useState<DeceptionAssessment[]>([]);
  const [detail, setDetail] = useState<DeceptionDetail | null>(null);
  const [ai, setAi] = useState<DeceptionStatus | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const [projectId, setProjectId] = useState(projects[0]?.id ?? "");
  const [title, setTitle] = useState("AI deception security review");
  const [environment, setEnvironment] = useState("");
  const [configuration, setConfiguration] = useState("");
  const [statement, setStatement] = useState("");
  const [confirmed, setConfirmed] = useState(false);

  const loadList = useCallback(async () => {
    const result = await api().deceptionAssessments(workspaceId, 25);
    if (result.error) {
      setError(result.error.message);
      return;
    }
    setRows(result.data?.assessments ?? []);
    setError(null);
  }, [api, workspaceId]);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const result = await api().deceptionStatus();
      if (cancelled) return;
      if (result.error) {
        setAiError(result.error.message);
        return;
      }
      setAi(result.data ?? null);
      setAiError(null);
    })();
    return () => {
      cancelled = true;
    };
  }, [api]);

  const coverage = detail?.assessment.coverage ?? null;

  const grouped = useMemo(() => {
    const items = detail?.items ?? [];
    return GROUP_ORDER.map((category) => ({
      category,
      title: GROUP_TITLES[category] ?? category,
      items: items.filter((item) => item.category === category),
    })).filter((group) => group.items.length > 0);
  }, [detail]);

  async function startReview() {
    if (!canWrite || !projectId) return;
    setError(null);
    setNotice(null);

    if (!confirmed || statement.trim().length < 20) {
      setError(
        "Confirm the authorisation and describe it in at least 20 characters before starting.",
      );
      return;
    }

    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(configuration) as Record<string, unknown>;
    } catch {
      setError("The configuration must be valid JSON. Nothing was sent.");
      return;
    }

    setBusy("create");
    try {
      const result = await api().createDeceptionAssessment(workspaceId, {
        project_id: projectId,
        title,
        environment,
        configuration: parsed,
        authorization: { statement, confirmed: true },
      });
      if (result.error) {
        setError(result.error.message);
        return;
      }
      setDetail(result.data ?? null);
      setNotice(
        "Deterministic review stored. AI analysis is a separate step and has not run yet.",
      );
      await loadList();
    } finally {
      setBusy(null);
    }
  }

  async function openAssessment(id: string) {
    setBusy(`open:${id}`);
    try {
      const result = await api().deceptionAssessment(id);
      if (result.error) {
        setError(result.error.message);
        return;
      }
      setDetail(result.data ?? null);
      setNotice(null);
    } finally {
      setBusy(null);
    }
  }

  async function runAnalysis() {
    if (!detail || !canWrite) return;
    setBusy("analyse");
    setError(null);
    setNotice(null);
    try {
      const result = await api().analyseDeceptionAssessment(detail.assessment.id);
      if (result.error) {
        setError(result.error.message);
        // The stored deterministic review is still valid; reload it as-is.
        await openAssessment(detail.assessment.id);
        return;
      }
      setDetail(result.data ?? detail);
      setNotice("AI analysis stored as hypotheses. Nothing was promoted to a finding.");
      await loadList();
    } finally {
      setBusy(null);
    }
  }

  async function triage(itemId: string, status: AssessmentItemStatus) {
    if (!detail) return;
    setBusy(`item:${itemId}`);
    setError(null);
    try {
      const result = await api().updateDeceptionItem(detail.assessment.id, itemId, status);
      if (result.error) {
        setError(result.error.message);
        return;
      }
      await openAssessment(detail.assessment.id);
    } finally {
      setBusy(null);
    }
  }

  function exportReport() {
    if (!detail) return;
    const payload = {
      generated_at: new Date().toISOString(),
      generator: "VibeCheck AI Deception Security",
      note: detail.classification_note,
      assessment: detail.assessment,
      coverage: detail.assessment.coverage,
      items: detail.items,
      ai_sessions: detail.ai_sessions,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `deception-review-${detail.assessment.id.slice(0, 8)}.json`;
    link.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6">
      <section className="panel p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <p className="mono-sm text-ash">AI reasoning layer</p>
            <p className="mt-1 text-[13px] text-fog">
              {aiError
                ? "AI status could not be read from the assessment service."
                : ai === null
                  ? "Checking gateway configuration…"
                  : ai.ai_ready
                    ? "AI connected: deception review and detection coverage are routed."
                    : "AI unavailable: no configured model declares the deception tasks. Deterministic review still runs."}
            </p>
          </div>
          <Pill tone={aiError ? "danger" : ai?.ai_ready ? "live" : "warn"}>
            {aiError ? "AI status unavailable" : ai === null ? "checking" : ai.ai_ready ? "AI connected" : "AI unavailable"}
          </Pill>
        </div>
        {ai && ai.models.length > 0 ? (
          <p className="mt-2 font-mono text-[10.5px] text-ash">
            routed: {ai.models.map((model) => `${model.provider}/${model.model}`).join(", ")}
          </p>
        ) : null}
        {ai?.problems?.length ? (
          <ul className="mt-2 space-y-1 font-mono text-[10.5px] text-ash">
            {ai.problems.slice(0, 4).map((problem) => (
              <li key={problem}>· {problem}</li>
            ))}
          </ul>
        ) : null}
      </section>

      {error ? <SetupNotice detail={error} /> : null}
      {notice ? (
        <p className="panel p-3 font-mono text-[11px] leading-relaxed text-ash">{notice}</p>
      ) : null}

      <section className="panel p-4">
        <h2 className="mono mb-3 text-ash">Start an authorised review</h2>
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="block">
            <span className="mono-sm text-ash">Project</span>
            <select
              className="input mt-1 w-full"
              value={projectId}
              onChange={(event) => setProjectId(event.target.value)}
              disabled={!canWrite || projects.length === 0}
            >
              {projects.length === 0 ? <option value="">No project in this workspace</option> : null}
              {projects.map((project) => (
                <option key={project.id} value={project.id}>
                  {project.name}
                </option>
              ))}
            </select>
          </label>
          <label className="block">
            <span className="mono-sm text-ash">Environment</span>
            <input
              className="input mt-1 w-full"
              value={environment}
              onChange={(event) => setEnvironment(event.target.value)}
              placeholder="staging lab, internal VLAN…"
              maxLength={200}
            />
          </label>
          <label className="block sm:col-span-2">
            <span className="mono-sm text-ash">Title</span>
            <input
              className="input mt-1 w-full"
              value={title}
              onChange={(event) => setTitle(event.target.value)}
              maxLength={160}
            />
          </label>
        </div>

        <label className="mt-3 block">
          <span className="mono-sm text-ash">
            Deception configuration (JSON: decoys, monitoring controls, recorded events)
          </span>
          <textarea
            className="input mt-1 h-44 w-full font-mono text-[11px]"
            value={configuration}
            onChange={(event) => setConfiguration(event.target.value)}
            spellCheck={false}
            placeholder='{"decoys":[{"id":"decoy-1","name":"…","asset":"…","kind":"honeypot","monitoring":["ctl-1"]}],"controls":[{"id":"ctl-1","name":"…","kind":"logging"}],"events":[]}'
          />
        </label>
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <button
            type="button"
            className="btn btn-outline h-8 px-2.5 text-[12px]"
            onClick={() => setConfiguration(JSON.stringify(EXAMPLE, null, 2))}
          >
            Insert example shape
          </button>
          <span className="font-mono text-[10px] text-ash">
            The example is a JSON shape, not a finding. Replace it with your own inventory.
          </span>
        </div>

        <div className="mt-4 rounded-sm border border-hairline/60 p-3">
          <p className="mono-sm text-ash">Authorization</p>
          <p className="mt-1 font-mono text-[10.5px] leading-relaxed text-ash">
            Only review deception infrastructure your workspace owns or is explicitly permitted to
            assess. This module reads the configuration you supply; it sends no traffic to any
            decoy or third party.
          </p>
          <label className="mt-2 flex items-start gap-2 text-[12px] text-fog">
            <input
              type="checkbox"
              className="mt-0.5"
              checked={confirmed}
              onChange={(event) => setConfirmed(event.target.checked)}
              disabled={!canWrite}
            />
            <span>I confirm this workspace is authorised to review the configuration above.</span>
          </label>
          <input
            className="input mt-2 w-full"
            value={statement}
            onChange={(event) => setStatement(event.target.value)}
            placeholder="Who owns the environment and why this review is permitted"
            maxLength={1000}
          />
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <button
            type="button"
            className="btn btn-primary h-9 px-3"
            onClick={() => void startReview()}
            disabled={!canWrite || busy !== null || !projectId}
          >
            {busy === "create" ? "Reviewing…" : "Run deterministic review"}
          </button>
          {!canWrite ? (
            <span className="font-mono text-[10.5px] text-ash">
              Your role can read this workspace but not start a review.
            </span>
          ) : null}
        </div>
      </section>

      <section>
        <div className="mb-2 flex items-center justify-between">
          <h2 className="mono text-ash">Review history</h2>
          <span className="font-mono text-[10px] text-ash">{rows.length} stored</span>
        </div>
        {rows.length === 0 ? (
          <EmptyState
            title="No deception review has run"
            body="A review appears here only after the backend stores the deterministic checks against a configuration you supplied."
          />
        ) : (
          <ul className="panel divide-y divide-hairline">
            {rows.map((row) => (
              <li key={row.id} className="flex items-center justify-between gap-3 px-4 py-3">
                <div className="min-w-0">
                  <p className="truncate text-[13px] text-fog">{row.title}</p>
                  <p className="mt-0.5 font-mono text-[10px] text-ash">
                    {when(row.created_at)} · {row.environment || "environment not set"}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <Pill tone={statusTone(row.status)}>{row.status}</Pill>
                  <button
                    type="button"
                    className="btn btn-outline h-8 px-2.5 text-[12px]"
                    onClick={() => void openAssessment(row.id)}
                    disabled={busy !== null}
                  >
                    Open
                  </button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>

      {detail ? (
        <section className="space-y-5">
          <div className="panel p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 className="text-[15px] text-fog">{detail.assessment.title}</h2>
                <p className="mt-1 font-mono text-[10.5px] text-ash">
                  {when(detail.assessment.created_at)} ·{" "}
                  {detail.assessment.environment || "environment not set"} · status{" "}
                  {detail.assessment.status}
                </p>
                {detail.assessment.error_message ? (
                  <p className="mt-2 font-mono text-[10.5px] leading-relaxed text-amber-200/80">
                    {detail.assessment.error_message}
                  </p>
                ) : null}
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  className="btn btn-primary h-9 px-3"
                  onClick={() => void runAnalysis()}
                  disabled={!canWrite || busy !== null || detail.assessment.status === "analysing"}
                >
                  {busy === "analyse" ? "Analysing…" : "Run AI analysis"}
                </button>
                <button
                  type="button"
                  className="btn btn-outline h-9 px-3"
                  onClick={exportReport}
                >
                  Export report (JSON)
                </button>
              </div>
            </div>

            {coverage ? (
              <div className="mt-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
                {[
                  { label: "Decoys", value: coverage.decoys },
                  { label: "Unmonitored", value: coverage.decoys_unmonitored },
                  { label: "Controls w/ evidence", value: coverage.controls_with_evidence },
                  { label: "Gap items", value: coverage.gap_items },
                ].map((tile) => (
                  <div key={tile.label} className="rounded-sm border border-hairline/60 p-3">
                    <p className="mono-sm text-ash">{tile.label}</p>
                    <p className="mt-1 font-mono text-[18px] text-fog">{tile.value}</p>
                  </div>
                ))}
              </div>
            ) : null}
            {coverage ? (
              <p className="mt-2 font-mono text-[10px] leading-relaxed text-ash">{coverage.note}</p>
            ) : null}
          </div>

          {grouped.length === 0 ? (
            <EmptyState
              title="No gaps were produced"
              body="That means the supplied configuration had no failing checks — not that the deployment is secure. Widen the inventory and re-run."
            />
          ) : (
            grouped.map((group) => (
              <div key={group.category}>
                <h3 className="mono mb-2 text-ash">
                  {group.title} · {group.items.length}
                </h3>
                <ul className="panel divide-y divide-hairline">
                  {group.items.map((item) => (
                    <ItemRow
                      key={item.id}
                      item={item}
                      busy={busy}
                      canWrite={canWrite}
                      onTriage={(status) => void triage(item.id, status)}
                    />
                  ))}
                </ul>
              </div>
            ))
          )}

          <div className="panel p-4">
            <h3 className="mono mb-2 text-ash">Verification history</h3>
            {detail.ai_sessions.length === 0 ? (
              <p className="font-mono text-[10.5px] leading-relaxed text-ash">
                No AI task has run for this review. Deterministic results stand on their own.
              </p>
            ) : (
              <ul className="divide-y divide-hairline/60">
                {detail.ai_sessions.map((session) => (
                  <li key={session.id} className="py-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="font-mono text-[11px] text-fog">
                        {session.task} · {session.provider ?? "no provider"}/
                        {session.model ?? "no model"}
                      </p>
                      <Pill
                        tone={
                          session.status === "completed"
                            ? "live"
                            : session.status === "failed"
                              ? "danger"
                              : "warn"
                        }
                      >
                        {session.status.replace(/_/g, " ")}
                      </Pill>
                    </div>
                    <p className="mt-1 font-mono text-[10px] text-ash">
                      {when(session.created_at)}
                      {session.latency_ms ? ` · ${session.latency_ms} ms` : ""}
                      {session.prompt_tokens ? ` · ${session.prompt_tokens} prompt tokens` : ""}
                    </p>
                    {session.summary ? (
                      <p className="mt-1 text-[12px] leading-relaxed text-fog">{session.summary}</p>
                    ) : null}
                    {session.detail ? (
                      <p className="mt-1 font-mono text-[10px] leading-relaxed text-ash">
                        {session.detail}
                      </p>
                    ) : null}
                    {session.unsupported_refs?.length ? (
                      <p className="mt-1 font-mono text-[10px] text-amber-200/80">
                        dropped refs: {session.unsupported_refs.join(", ")}
                      </p>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <p className="font-mono text-[10px] leading-relaxed text-ash">
            {detail.classification_note}
          </p>
        </section>
      ) : null}
    </div>
  );
}

function ItemRow({
  item,
  busy,
  canWrite,
  onTriage,
}: {
  item: DeceptionItem;
  busy: string | null;
  canWrite: boolean;
  onTriage: (status: AssessmentItemStatus) => void;
}) {
  const refs = item.evidence_refs ?? [];
  const isAi = item.classification === "ai_hypothesis";
  return (
    <li className="px-4 py-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="text-[13px] text-fog">{item.title}</p>
          <p className="mt-1 flex flex-wrap items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.12em] text-ash">
            <Pill tone={SEVERITY_TONE[item.severity ?? "low"] ?? "muted"}>
              {item.severity ?? "unrated"}
            </Pill>
            <span>{item.kind.replace(/_/g, " ")}</span>
            <span>·</span>
            <span>{isAi ? "AI hypothesis" : "deterministic"}</span>
            <span>·</span>
            <span>confidence {item.confidence ?? "n/a"}</span>
            <span>·</span>
            <span>{item.status}</span>
          </p>
        </div>
      </div>
      {item.detail ? (
        <p className="mt-2 whitespace-pre-wrap text-[12.5px] leading-relaxed text-fog/85">
          {item.detail}
        </p>
      ) : null}
      {item.remediation ? (
        <p className="mt-2 text-[12px] leading-relaxed text-ash">
          <span className="mono-sm text-ash">Recommendation · </span>
          {item.remediation}
        </p>
      ) : null}
      {refs.length > 0 ? (
        <p className="mt-2 font-mono text-[10px] text-ash">evidence: {refs.join(", ")}</p>
      ) : (
        <p className="mt-2 font-mono text-[10px] text-ash">
          evidence: none recorded — this cannot be marked verified
        </p>
      )}
      {canWrite ? (
        <div className="mt-2 flex flex-wrap gap-2">
          {TRIAGE.map((action) => (
            <button
              key={action.id}
              type="button"
              className="btn btn-outline h-7 px-2 text-[11px]"
              onClick={() => onTriage(action.id)}
              disabled={busy !== null || item.status === action.id}
            >
              {action.label}
            </button>
          ))}
        </div>
      ) : null}
    </li>
  );
}
