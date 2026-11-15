"use client";

import { useCallback, useEffect, useState } from "react";

import { createApiClient, type ScannerRecord, type ScannerRun } from "@/lib/api/client";
import {
  formatDuration,
  scannerReadiness,
  stateLabel,
  stateTone,
} from "@/lib/scanners/status";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";
import { cn } from "@/lib/cn";

/**
 * Scanner management surface.
 *
 * Everything shown here comes from the running backend: whether the engine is
 * installed, its version, whether it can execute, and what its last runs
 * actually did. A missing backend reports that state rather than a green card.
 */
export function ScannerPanel({ workspaceId }: { workspaceId: string }) {
  const [scanner, setScanner] = useState<ScannerRecord | null>(null);
  const [runs, setRuns] = useState<ScannerRun[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [probing, setProbing] = useState(false);

  const api = useCallback(() => createApiClient(getSupabaseBrowserClient()), []);

  const load = useCallback(async () => {
    setError(null);
    const response = await api().workspaceScanner(workspaceId, "semgrep");
    if (response.error) {
      setError(response.error.message);
      setScanner(null);
      setRuns([]);
      setLoading(false);
      return;
    }
    setScanner(response.data.scanner);
    setRuns(response.data.runs);
    setLoading(false);
  }, [api, workspaceId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function onProbe() {
    setProbing(true);
    setError(null);
    const response = await api().probeScanner("semgrep");
    setProbing(false);
    if (response.error) {
      setError(response.error.message);
      return;
    }
    setScanner(response.data.scanner);
  }

  const readiness = scanner
    ? scannerReadiness({
        available: scanner.available,
        healthy: scanner.healthy,
        detail: scanner.detail,
      })
    : null;

  return (
    <section className="panel p-5" aria-labelledby="semgrep-heading">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="semgrep-heading" className="display-sub text-fog">
            Semgrep
          </h2>
          <p className="mono-sm mt-1 text-ash">Source code · rule-based analysis</p>
        </div>
        <div className="flex items-center gap-2">
          {readiness ? (
            <span
              className={cn(
                "chip",
                readiness.tone === "live"
                  ? "chip-live"
                  : readiness.tone === "danger"
                    ? "border-red-500/40 text-red-300"
                    : "chip-dev",
              )}
            >
              <span className="chip-dot" />
              {readiness.label}
            </span>
          ) : null}
          <button
            type="button"
            onClick={onProbe}
            disabled={probing}
            className="btn btn-outline h-8 px-3 text-[9.5px] disabled:opacity-50"
          >
            {probing ? "Checking…" : "Run health check"}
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

      {loading && !scanner ? (
        <p className="mt-4 font-mono text-[11px] text-ash">Reading scanner status…</p>
      ) : null}

      {scanner ? (
        <>
          <dl className="mt-4 grid gap-3 sm:grid-cols-2">
            <div>
              <dt className="mono-sm text-ash">Installed version</dt>
              <dd className="mt-0.5 font-mono text-[12px] text-fog">{scanner.version}</dd>
            </div>
            <div>
              <dt className="mono-sm text-ash">Binary</dt>
              <dd className="mt-0.5 break-all font-mono text-[11px] text-muted">
                {scanner.binary_path ?? "not resolved"}
              </dd>
            </div>
            <div className="sm:col-span-2">
              <dt className="mono-sm text-ash">Status</dt>
              <dd className="mt-0.5 font-mono text-[11px] leading-relaxed text-muted">
                {scanner.detail}
              </dd>
            </div>
            <div className="sm:col-span-2">
              <dt className="mono-sm text-ash">Languages</dt>
              <dd className="mt-1 flex flex-wrap gap-1.5">
                {scanner.languages.map((language) => (
                  <span key={language} className="chip">
                    {language}
                  </span>
                ))}
              </dd>
            </div>
            <div className="sm:col-span-2">
              <dt className="mono-sm text-ash">Health checks</dt>
              <dd className="mt-1 space-y-1">
                {scanner.checks.map((check) => (
                  <p key={check.name} className="font-mono text-[10.5px] text-muted">
                    <span
                      className={cn(
                        "mr-1.5 uppercase tracking-[0.12em]",
                        check.status === "passed" ? "text-lavender" : "text-red-300",
                      )}
                    >
                      {check.status}
                    </span>
                    {check.name}
                    {check.detail ? ` · ${check.detail}` : ""}
                  </p>
                ))}
              </dd>
            </div>
            {scanner.config?.rules_path ? (
              <div className="sm:col-span-2">
                <dt className="mono-sm text-ash">Rule source</dt>
                <dd className="mt-0.5 break-all font-mono text-[10.5px] text-muted">
                  {String(scanner.config.rule_source ?? "bundled")} ·{" "}
                  {String(scanner.config.rules_path)}
                </dd>
              </div>
            ) : null}
          </dl>

          <div className="mt-5 border-t border-hairline pt-4">
            <div className="flex items-center justify-between gap-3">
              <h3 className="mono text-ash">Last executions</h3>
              <button
                type="button"
                onClick={() => void load()}
                className="mono-sm text-ash hover:text-fog"
              >
                Refresh
              </button>
            </div>
            {runs.length === 0 ? (
              <p className="mt-2 font-mono text-[11px] leading-relaxed text-ash">
                No Semgrep run has been recorded in this workspace yet. Start an
                assessment to produce one.
              </p>
            ) : (
              <ul className="mt-2 divide-y divide-hairline-soft">
                {runs.map((run) => (
                  <li key={`${run.scan_id}-${run.finished_at ?? ""}`} className="py-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-[11px] text-fog">
                        {run.scan_id ? run.scan_id.slice(0, 8) : "unknown scan"}
                      </span>
                      <span className="flex items-center gap-3 font-mono text-[10px] text-ash">
                        <span>{formatDuration(run.duration_ms)}</span>
                        <span>{run.findings_total ?? 0} findings</span>
                        <span
                          className={cn(
                            "uppercase tracking-[0.12em]",
                            stateTone(run.job_status) === "live"
                              ? "text-lavender"
                              : stateTone(run.job_status) === "danger"
                                ? "text-red-300"
                                : "text-ash",
                          )}
                        >
                          {stateLabel(run.job_status)}
                        </span>
                      </span>
                    </div>
                    <p className="mt-0.5 font-mono text-[10px] text-ash">
                      {run.finished_at
                        ? `finished ${new Date(run.finished_at).toLocaleString()}`
                        : "not finished"}
                      {run.error_message ? ` · ${run.error_message}` : ""}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </>
      ) : null}
    </section>
  );
}
