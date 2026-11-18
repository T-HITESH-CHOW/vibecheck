"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { Pill } from "@/components/app/ui";
import {
  createApiClient,
  type AiHealth,
  type AiJob,
  type AiStatus,
  type AiTask,
  type AiUsage,
} from "@/lib/api/client";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";
import { cn } from "@/lib/cn";

const TASKS: Array<{ id: AiTask; label: string }> = [
  { id: "finding_explanation", label: "Explain finding" },
  { id: "finding_correlation", label: "Correlate findings" },
  { id: "code_review", label: "Review cited code" },
  { id: "remediation", label: "Remediation plan" },
  { id: "report_generation", label: "Report section" },
  { id: "executive_summary", label: "Executive summary" },
];

const ACTIVE = new Set(["queued", "running"]);

function statusTone(status: string) {
  if (status === "completed") return "live" as const;
  if (status === "failed") return "danger" as const;
  if (status === "running") return "warn" as const;
  return "muted" as const;
}

function formatWhen(iso: string | null): string {
  if (!iso) return "—";
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
}

/**
 * AI operations surface.
 *
 * Everything shown is read from the backend: which providers are configured,
 * which models each one actually serves, how a task is routed, what the queued
 * jobs did, and what the provider reported for tokens and cost. When the model
 * layer is not configured the panel says so and offers nothing to click — it
 * never simulates an answer.
 */
export function AiOperationsPanel({
  workspaceId,
  findings,
  canWrite,
}: {
  workspaceId: string;
  findings: Array<{ id: string; title: string; severity: string }>;
  canWrite: boolean;
}) {
  const api = useCallback(() => createApiClient(getSupabaseBrowserClient()), []);

  const [status, setStatus] = useState<AiStatus | null>(null);
  const [jobs, setJobs] = useState<AiJob[]>([]);
  const [usage, setUsage] = useState<AiUsage | null>(null);
  const [health, setHealth] = useState<AiHealth | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [probing, setProbing] = useState(false);

  const [findingId, setFindingId] = useState(findings[0]?.id ?? "");
  const [task, setTask] = useState<AiTask>("finding_explanation");
  const [queueing, setQueueing] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState<string | null>(null);

  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const load = useCallback(async () => {
    const [statusRes, jobsRes, usageRes] = await Promise.all([
      api().aiStatus(),
      api().aiJobs(workspaceId, 20),
      api().aiUsage(workspaceId),
    ]);

    if (!mounted.current) return;

    // The job store is asked for jobs and usage, so the same failure can arrive
    // twice; show it once.
    const problems = Array.from(
      new Set(
        [statusRes.error, jobsRes.error, usageRes.error]
          .filter(Boolean)
          .map((entry) => entry!.message),
      ),
    );

    setError(problems.length ? problems.join(" · ") : null);
    if (statusRes.data) setStatus(statusRes.data);
    if (jobsRes.data) setJobs(jobsRes.data.jobs);
    if (usageRes.data) setUsage(usageRes.data);
    setLoading(false);
  }, [api, workspaceId]);

  useEffect(() => {
    void load();
  }, [load]);

  const pending = useMemo(() => jobs.some((job) => ACTIVE.has(job.status)), [jobs]);

  // Poll only while something is actually running; a finished list stops asking.
  useEffect(() => {
    if (!pending) return;
    const timer = window.setInterval(() => void load(), 5000);
    return () => window.clearInterval(timer);
  }, [pending, load]);

  async function onProbe() {
    setProbing(true);
    setError(null);
    const response = await api().aiHealth();
    if (!mounted.current) return;
    setProbing(false);
    if (response.error) {
      setError(response.error.message);
      return;
    }
    setHealth(response.data);
  }

  async function onQueue(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!findingId) {
      setMessage("Pick a finding first.");
      return;
    }
    setQueueing(true);
    setMessage(null);
    setError(null);
    const response = await api().createAiJob(workspaceId, findingId, task);
    if (!mounted.current) return;
    setQueueing(false);
    if (response.error) {
      setError(response.error.message);
      return;
    }
    setMessage(`Queued ${response.data.job.id.slice(0, 8)}. It runs in the worker; this page updates on its own.`);
    void load();
  }

  async function onCancel(jobId: string) {
    setCancelling(jobId);
    const response = await api().cancelAiJob(jobId);
    if (!mounted.current) return;
    setCancelling(null);
    if (response.error) {
      setError(response.error.message);
      return;
    }
    setMessage(response.data.detail);
    void load();
  }

  const registry = status?.registry;
  const routing = status?.routing;

  return (
    <section className="panel p-5" aria-labelledby="ai-operations">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="ai-operations" className="display-sub text-fog">
            AI analysis operations
          </h2>
          <p className="mono-sm mt-1 text-ash">
            Provider registry · task routing · jobs · usage
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onProbe}
            disabled={probing}
            className="btn btn-outline h-8 px-3 text-[9.5px] disabled:opacity-50"
          >
            {probing ? "Probing…" : "Check providers"}
          </button>
          <button
            type="button"
            onClick={() => void load()}
            disabled={loading}
            className="mono-sm text-ash hover:text-fog disabled:opacity-50"
          >
            Refresh
          </button>
        </div>
      </div>

      {error ? (
        <p
          role="alert"
          className="mt-4 border border-amber-500/30 bg-amber-500/10 px-3 py-2 font-mono text-[11px] leading-relaxed text-amber-200"
        >
          {error}
        </p>
      ) : null}

      {message ? (
        <p role="status" className="mt-4 border border-hairline px-3 py-2 font-mono text-[11px] text-muted">
          {message}
        </p>
      ) : null}

      {loading && !status ? (
        <p className="mt-4 font-mono text-[11px] text-ash">Reading AI configuration…</p>
      ) : null}

      {registry ? (
        <div className="mt-4 grid gap-3 sm:grid-cols-3">
          <div className="border border-hairline px-3 py-2">
            <p className="mono-sm text-ash">Providers</p>
            <p className="mt-1 font-mono text-[13px] text-fog">
              {registry.configured
                ? `${registry.providers.filter((p) => p.api_key_set).length} configured`
                : "none configured"}
            </p>
          </div>
          <div className="border border-hairline px-3 py-2">
            <p className="mono-sm text-ash">Declared models</p>
            <p className="mt-1 font-mono text-[13px] text-fog">{registry.models.length}</p>
          </div>
          <div className="border border-hairline px-3 py-2">
            <p className="mono-sm text-ash">Routable tasks</p>
            <p className="mt-1 font-mono text-[13px] text-fog">
              {routing?.tasks.filter((row) => row.available).length ?? 0}/{routing?.tasks.length ?? 0}
            </p>
          </div>
        </div>
      ) : null}

      {registry && !registry.configured ? (
        <p className="mt-4 font-mono text-[11px] leading-relaxed text-ash">
          No AI provider is configured. Scanner results, plans and reports still work;
          only model-assisted analysis is unavailable. Set <code>AI_PROVIDERS</code>{" "}
          (see docs/AI_ORCHESTRATION.md) or the existing <code>OMNIROUTE_BASE_URL</code> /{" "}
          <code>OMNIROUTE_API_KEY</code> pair.
        </p>
      ) : null}

      {registry?.problems.length ? (
        <div className="mt-4">
          <p className="mono-sm text-ash">Configuration problems</p>
          <ul className="mt-1 space-y-1 font-mono text-[10.5px] leading-relaxed text-amber-200">
            {registry.problems.map((problem) => (
              <li key={problem}>· {problem}</li>
            ))}
          </ul>
        </div>
      ) : null}

      {registry?.providers.length ? (
        <div className="mt-5 border-t border-hairline pt-4">
          <h3 className="mono text-ash">Providers and models</h3>
          <div className="mt-2 overflow-x-auto">
            <table className="w-full min-w-[40rem] border-collapse text-left">
              <thead className="border-b border-hairline">
                <tr className="mono-sm text-ash">
                  <th className="px-2 py-2 font-normal">Provider</th>
                  <th className="px-2 py-2 font-normal">Model</th>
                  <th className="px-2 py-2 font-normal">Tasks declared</th>
                  <th className="px-2 py-2 font-normal">Latency</th>
                  <th className="px-2 py-2 font-normal">Pricing</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-hairline/60">
                {registry.providers.flatMap((provider) =>
                  provider.models.length === 0
                    ? [
                        <tr key={`${provider.name}-none`}>
                          <td className="px-2 py-2 font-mono text-[11px] text-fog">
                            {provider.name}
                          </td>
                          <td colSpan={4} className="px-2 py-2 font-mono text-[10.5px] text-ash">
                            credential {provider.api_key_set ? "set" : "missing"} · no models declared,
                            so nothing routes to it
                          </td>
                        </tr>,
                      ]
                    : provider.models.map((model) => (
                        <tr key={model.key}>
                          <td className="px-2 py-2 font-mono text-[11px] text-fog">
                            {provider.name}
                          </td>
                          <td className="px-2 py-2 font-mono text-[11px] text-muted">
                            {model.model}
                          </td>
                          <td className="px-2 py-2 font-mono text-[10px] text-ash">
                            {model.tasks.length ? model.tasks.join(", ") : "none"}
                          </td>
                          <td className="px-2 py-2 font-mono text-[10px] text-ash">{model.latency}</td>
                          <td className="px-2 py-2 font-mono text-[10px] text-ash">
                            {model.pricing_known ? "declared" : "unknown"}
                          </td>
                        </tr>
                      )),
                )}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}

      {health ? (
        <div className="mt-5 border-t border-hairline pt-4">
          <h3 className="mono text-ash">Provider probe</h3>
          <ul className="mt-2 space-y-2">
            {health.providers.map((probe) => (
              <li key={probe.provider} className="font-mono text-[10.5px] leading-relaxed text-muted">
                <span className="text-fog">{probe.provider}</span> ·{" "}
                {probe.configured ? (probe.reachable ? "reachable" : "not reachable") : "not configured"}
                {probe.detail ? ` · ${probe.detail}` : ""}
                {probe.models.length ? (
                  <p className="text-ash">served: {probe.models.slice(0, 12).join(", ")}</p>
                ) : null}
                {probe.declared_not_served?.length ? (
                  <p className="text-amber-200">
                    declared but not served: {probe.declared_not_served.join(", ")}
                  </p>
                ) : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {routing ? (
        <div className="mt-5 border-t border-hairline pt-4">
          <h3 className="mono text-ash">Routing by task</h3>
          <ul className="mt-2 space-y-1.5">
            {routing.tasks.map((row) => (
              <li key={row.task} className="font-mono text-[10.5px] leading-relaxed">
                <span className="text-muted">{row.task}</span>
                <span className="ml-2 text-ash">[{row.strategy}]</span>
                <span className="ml-2">
                  {row.available ? (
                    <span className="text-lavender">
                      {row.candidates.map((candidate) => candidate.key).join(" → ")}
                    </span>
                  ) : (
                    <span className="text-amber-200">no model declared for this task</span>
                  )}
                </span>
                {row.skipped.length ? (
                  <p className="text-ash">
                    skipped:{" "}
                    {row.skipped
                      .slice(0, 4)
                      .map((skip) => `${skip.model} (${skip.reason})`)
                      .join("; ")}
                  </p>
                ) : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {registry ? (
        <form onSubmit={onQueue} className="mt-5 border-t border-hairline pt-4">
          <h3 className="mono text-ash">Queue an analysis</h3>
          {!canWrite ? (
            <p className="mt-2 font-mono text-[10.5px] text-ash">
              Your role can read AI jobs but not queue one.
            </p>
          ) : findings.length === 0 ? (
            <p className="mt-2 font-mono text-[10.5px] text-ash">
              No stored findings to analyse. Run an assessment first.
            </p>
          ) : (
            <div className="mt-2 flex flex-wrap items-end gap-2">
              <label className="block min-w-[16rem] flex-1">
                <span className="mono-sm text-ash">Finding</span>
                <select
                  value={findingId}
                  onChange={(event) => setFindingId(event.target.value)}
                  className="mt-1 block h-9 w-full border border-hairline bg-void px-2 font-mono text-[11.5px] text-fog"
                >
                  {findings.map((finding) => (
                    <option key={finding.id} value={finding.id}>
                      {finding.severity} · {finding.title.slice(0, 70)}
                    </option>
                  ))}
                </select>
              </label>
              <label className="block">
                <span className="mono-sm text-ash">Task</span>
                <select
                  value={task}
                  onChange={(event) => setTask(event.target.value as AiTask)}
                  className="mt-1 block h-9 border border-hairline bg-void px-2 font-mono text-[11.5px] text-fog"
                >
                  {TASKS.map((entry) => (
                    <option key={entry.id} value={entry.id}>
                      {entry.label}
                    </option>
                  ))}
                </select>
              </label>
              <button
                type="submit"
                disabled={queueing || !registry.configured}
                className="btn btn-primary h-9 px-3 disabled:opacity-50"
              >
                {queueing ? "Queueing…" : "Queue analysis"}
              </button>
            </div>
          )}
          <p className="mt-2 font-mono text-[10px] text-ash">
            The job returns immediately; the worker calls the provider. Results are
            labelled AI interpretation and never merged into scanner evidence.
          </p>
        </form>
      ) : null}

      <div className="mt-5 border-t border-hairline pt-4">
        <div className="flex items-center justify-between gap-3">
          <h3 className="mono text-ash">Recent AI jobs</h3>
          {pending ? (
            <span className="font-mono text-[10px] text-lavender">live · polling</span>
          ) : null}
        </div>
        {jobs.length === 0 ? (
          <p className="mt-2 font-mono text-[10.5px] leading-relaxed text-ash">
            No AI analysis has been queued in this workspace.
          </p>
        ) : (
          <ul className="mt-2 divide-y divide-hairline-soft">
            {jobs.map((job) => (
              <li key={job.id} className="py-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-[11px] text-fog">
                    {job.task} · {job.id.slice(0, 8)}
                  </span>
                  <span className="flex items-center gap-3">
                    <Pill tone={statusTone(job.status)}>{job.status}</Pill>
                    {ACTIVE.has(job.status) && canWrite ? (
                      <button
                        type="button"
                        onClick={() => void onCancel(job.id)}
                        disabled={cancelling === job.id}
                        className="mono-sm text-ash hover:text-fog disabled:opacity-50"
                      >
                        {cancelling === job.id ? "Cancelling…" : "Cancel"}
                      </button>
                    ) : null}
                  </span>
                </div>
                <p className="mt-0.5 font-mono text-[10px] text-ash">
                  {job.provider && job.model ? `${job.provider}/${job.model} · ` : ""}
                  {job.latency_ms ? `${job.latency_ms} ms · ` : ""}
                  {job.prompt_tokens != null ? `${job.prompt_tokens} in / ${job.completion_tokens ?? 0} out · ` : ""}
                  {job.cost_usd != null ? `$${job.cost_usd.toFixed(6)} · ` : "cost not priced · "}
                  {formatWhen(job.finished_at ?? job.created_at)}
                </p>
                {job.error_message ? (
                  <p className="mt-0.5 font-mono text-[10px] text-amber-200">{job.error_message}</p>
                ) : null}
                {job.result && typeof job.result.summary === "string" && job.result.summary ? (
                  <p className={cn("mt-1 text-[11.5px] leading-relaxed text-muted")}>
                    {job.result.summary}
                    {Array.isArray(job.result.labels) ? (
                      <span className="mt-1 block font-mono text-[9.5px] uppercase tracking-[0.12em] text-ash">
                        {(job.result.labels as string[]).join(" · ")}
                      </span>
                    ) : null}
                  </p>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </div>

      {usage ? (
        <div className="mt-5 border-t border-hairline pt-4">
          <h3 className="mono text-ash">Usage</h3>
          <p className="mt-1 font-mono text-[10.5px] text-muted">
            {usage.totals.jobs} completed job(s) · {usage.totals.prompt_tokens} prompt /{" "}
            {usage.totals.completion_tokens} completion tokens ·{" "}
            {usage.totals.cost_usd != null ? `$${usage.totals.cost_usd.toFixed(6)}` : "cost unknown"} ·{" "}
            {usage.totals.latency_ms_avg != null ? `${usage.totals.latency_ms_avg} ms avg` : "no latency samples"}
          </p>
          <p className="mt-1 font-mono text-[10px] text-ash">{usage.cost_note}</p>
          {usage.by_model.length ? (
            <ul className="mt-2 space-y-1 font-mono text-[10px] text-ash">
              {usage.by_model.map((row) => (
                <li key={`${row.provider}/${row.model}`}>
                  {row.provider}/{row.model} · {row.jobs} job(s) · {row.prompt_tokens}/
                  {row.completion_tokens} tokens · {row.latency_ms_avg} ms avg
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}
