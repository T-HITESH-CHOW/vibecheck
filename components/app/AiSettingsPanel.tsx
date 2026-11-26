"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import { Pill } from "@/components/app/ui";
import {
  createApiClient,
  type WorkspaceAiStatus,
  type WorkspaceAiUsage,
} from "@/lib/api/client";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

const STATUS_COPY: Record<
  WorkspaceAiStatus["status"],
  { label: string; tone: "muted" | "live" | "warn" | "danger" }
> = {
  disabled: { label: "Off", tone: "muted" },
  activating: { label: "Setting up", tone: "warn" },
  active: { label: "Ready", tone: "live" },
  needs_attention: { label: "Needs attention", tone: "warn" },
  no_eligible_model: { label: "No eligible model", tone: "warn" },
  unavailable: { label: "Temporarily unavailable", tone: "warn" },
};

const CONDITIONS = [
  "AI features explain and summarise findings; they do not scan your code. Deterministic scanner results exist whether or not AI is on.",
  "Requests are sent to an external model gateway and the third-party provider behind it. Those providers apply their own privacy and retention policies.",
  "Only approved, keyless, free models are used. VibeCheck never sends a request to a paid model and never charges for AI.",
  "Free model availability and quotas change without notice, so AI can become unavailable at any time.",
  "Only redacted finding and evidence text is sent — never credentials, environment files or whole repositories.",
  "Model output can be wrong. Every AI conclusion is shown next to the evidence it cites and must be reviewed by a person.",
  "You can disable AI at any time; disabling stops new AI requests from this workspace immediately.",
];

/**
 * Workspace AI settings.
 *
 * The status shown here is the backend's answer, not a guess: a running gateway
 * is not enough, so "Ready" requires an approved model and a completed synthetic
 * request. Every other state explains what is missing.
 */
export function AiSettingsPanel({
  workspaceId,
  canManage,
}: {
  workspaceId: string;
  canManage: boolean;
}) {
  const [status, setStatus] = useState<WorkspaceAiStatus | null>(null);
  const [usage, setUsage] = useState<WorkspaceAiUsage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [accepted, setAccepted] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const polls = useRef(0);

  const api = useCallback(() => createApiClient(getSupabaseBrowserClient()), []);

  const load = useCallback(async () => {
    const response = await api().workspaceAiStatus(workspaceId);
    if (response.error) {
      setError(response.error.message);
      setStatus(null);
      setLoading(false);
      return;
    }
    setError(null);
    setStatus(response.data);
    setLoading(false);
    if (response.data.status === "active") {
      const usageResponse = await api().workspaceAiUsage(workspaceId);
      if (!usageResponse.error) setUsage(usageResponse.data);
    }
  }, [api, workspaceId]);

  useEffect(() => {
    void load();
  }, [load]);

  // "Setting up" is a short server-side job. Poll a bounded number of times and
  // then stop rather than spinning forever behind the user's back.
  useEffect(() => {
    if (status?.status !== "activating") return;
    if (polls.current >= 20) return;
    const timer = window.setTimeout(() => {
      polls.current += 1;
      void load();
    }, 3000);
    return () => window.clearTimeout(timer);
  }, [status, load]);

  async function onEnable() {
    if (!status) return;
    setBusy(true);
    setNotice(null);
    const response = await api().aiActivate(workspaceId, status.consent_version);
    setBusy(false);
    if (response.error) {
      setError(response.error.message);
      return;
    }
    setNotice(response.data.detail);
    polls.current = 0;
    await load();
  }

  async function onDisable() {
    setBusy(true);
    setNotice(null);
    const response = await api().aiDisable(workspaceId);
    setBusy(false);
    if (response.error) {
      setError(response.error.message);
      return;
    }
    setNotice(response.data.detail);
    await load();
  }

  if (loading) {
    return (
      <section className="mb-5 panel p-5">
        <p className="mono-sm text-ash">Workspace AI</p>
        <p className="mt-2 font-mono text-[11px] text-ash">Reading AI settings…</p>
      </section>
    );
  }

  if (error || !status) {
    return (
      <section className="mb-5 panel border-amber-400/25 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <p className="mono-sm text-ash">Workspace AI</p>
            <h2 className="mt-1 text-[13.5px] text-fog">AI settings unavailable</h2>
          </div>
          <Pill tone="warn">Not provisioned</Pill>
        </div>
        <p className="mt-2 max-w-2xl font-mono text-[10.5px] leading-relaxed text-ash">
          {error ??
            "The AI settings could not be read. This usually means the workspace_ai migration has not been applied to this database, or the backend is unreachable."}
        </p>
      </section>
    );
  }

  const copy = STATUS_COPY[status.status];
  const consentAccepted = status.consent.accepted;

  return (
    <section aria-labelledby="workspace-ai-heading" className="mb-5 panel p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="mono-sm text-ash">Workspace AI</p>
          <h2
            id="workspace-ai-heading"
            className="mt-1 font-display text-[17px] tracking-[-0.02em] text-fog"
          >
            Free, keyless AI for this workspace
          </h2>
        </div>
        <Pill tone={copy.tone}>{copy.label}</Pill>
      </div>

      {status.status === "active" ? (
        <div className="mt-4 grid gap-3 sm:grid-cols-2">
          <div className="border border-hairline p-3">
            <p className="mono-sm text-ash">Route in use</p>
            <p className="mt-1 font-mono text-[11.5px] text-fog">
              {status.active_provider ?? "provider"} · {status.active_model ?? "model"}
            </p>
            <p className="mt-1 font-mono text-[10px] text-ash">
              {status.eligible_count} approved model
              {status.eligible_count === 1 ? "" : "s"} available
            </p>
          </div>
          <div className="border border-hairline p-3">
            <p className="mono-sm text-ash">Usage today</p>
            <p className="mt-1 font-mono text-[11.5px] text-fog">
              {usage ? `${usage.today} / ${usage.daily_limit} requests` : "reading…"}
            </p>
            <p className="mt-1 font-mono text-[10px] text-ash">
              {usage
                ? `${usage.remaining_today} remaining · ${usage.hourly_limit}/hour limit`
                : "Limits apply per workspace, not per user."}
            </p>
          </div>
          <div className="border border-hairline p-3 sm:col-span-2">
            <p className="mono-sm text-ash">Last health check</p>
            <p className="mt-1 font-mono text-[10.5px] text-ash">
              {status.last_health_at
                ? `${new Date(status.last_health_at).toLocaleString()} · ${
                    status.last_health_ok ? "model answered" : "model did not answer"
                  }`
                : "No health check recorded yet."}
            </p>
            {status.last_health_detail ? (
              <p className="mt-1 font-mono text-[10px] text-ash">
                {status.last_health_detail}
              </p>
            ) : null}
          </div>
        </div>
      ) : (
        <div className="mt-4 space-y-4">
          {status.status_reason ? (
            <p className="border-l-2 border-amber-400/50 pl-3 text-[13px] text-fog">
              {status.status_reason}
            </p>
          ) : null}

          {status.status === "no_eligible_model" ? (
            <p className="font-mono text-[10.5px] leading-relaxed text-ash">
              {status.catalogue_size} providers were reviewed and none passed the
              keyless, no-account, third-party-permitted test. AI stays off rather
              than routing your evidence to a model whose terms do not allow it.
            </p>
          ) : null}

          {status.status === "activating" ? (
            <p className="font-mono text-[10.5px] text-ash">
              Checking the gateway, the approved model list and a synthetic request.
              This page refreshes itself a few times, then stops.
            </p>
          ) : null}

          <fieldset className="space-y-2">
            <legend className="mono-sm text-ash">Conditions for using AI</legend>
            <ul className="space-y-1.5">
              {CONDITIONS.map((line) => (
                <li key={line} className="flex gap-2 text-[12.5px] leading-relaxed text-muted">
                  <span aria-hidden className="mt-[7px] h-1 w-1 shrink-0 rounded-full bg-lavender" />
                  <span>{line}</span>
                </li>
              ))}
            </ul>
          </fieldset>

          {status.status !== "activating" ? (
            <div className="space-y-3">
              {!consentAccepted ? (
                <label className="flex items-start gap-2 text-[12.5px] text-fog">
                  <input
                    type="checkbox"
                    className="mt-0.5 h-3.5 w-3.5 accent-violet-500"
                    checked={accepted}
                    onChange={(event) => setAccepted(event.target.checked)}
                    disabled={!canManage || busy}
                  />
                  <span>
                    I have read the conditions and accept them for this workspace
                    (version {status.consent_version}).
                  </span>
                </label>
              ) : (
                <p className="font-mono text-[10.5px] text-ash">
                  Conditions accepted on{" "}
                  {status.consent.accepted_at
                    ? new Date(status.consent.accepted_at).toLocaleString()
                    : "record"}{" "}
                  · version {status.consent.version ?? status.consent_version}
                </p>
              )}

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  className="btn btn-primary h-9 px-4"
                  onClick={onEnable}
                  disabled={!canManage || busy || (!consentAccepted && !accepted)}
                >
                  {busy ? "Working…" : "Enable AI"}
                </button>
                <button
                  type="button"
                  className="btn btn-outline h-9 px-3"
                  onClick={() => void load()}
                  disabled={busy}
                >
                  Refresh status
                </button>
                {!canManage ? (
                  <span className="font-mono text-[10px] text-ash">
                    Only the workspace owner can enable AI.
                  </span>
                ) : null}
              </div>
            </div>
          ) : null}
        </div>
      )}

      {status.status === "active" ? (
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <button
            type="button"
            className="btn btn-outline h-9 px-3"
            onClick={onDisable}
            disabled={!canManage || busy}
          >
            {busy ? "Working…" : "Disable AI"}
          </button>
          {!canManage ? (
            <span className="font-mono text-[10px] text-ash">
              Only the workspace owner can disable AI.
            </span>
          ) : null}
        </div>
      ) : null}

      {notice ? (
        <p className="mt-3 font-mono text-[10.5px] leading-relaxed text-ash">{notice}</p>
      ) : null}

      {status.rejected_models.length > 0 ? (
        <details className="mt-4">
          <summary className="cursor-pointer font-mono text-[10.5px] text-ash">
            {status.rejected_models.length} provider
            {status.rejected_models.length === 1 ? "" : "s"} reviewed and rejected
          </summary>
          <ul className="mt-2 space-y-1.5">
            {status.rejected_models.map((entry) => (
              <li key={entry.key} className="font-mono text-[10px] leading-relaxed text-ash">
                <span className="text-fog">{entry.key}</span> — {entry.reasons.join("; ")}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </section>
  );
}
