"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { Pill } from "@/components/app/ui";
import { createApiClient, type VerificationDecision } from "@/lib/api/client";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";
import { REQUIREMENT_STATUS_TONE } from "@/lib/contracts";

type ResultRow = {
  scenario_key: string;
  requirement_key: string | null;
  status: string;
  expected: string | null;
  actual: string | null;
  error_detail: string | null;
};

export function TenantIsolationRunner({
  workspaceId,
  projects,
  versions,
}: {
  workspaceId: string;
  projects: Array<{ id: string; name: string }>;
  versions: Array<{ id: string; label: string }>;
}) {
  const router = useRouter();
  const [projectId, setProjectId] = useState(projects[0]?.id ?? "");
  const [versionId, setVersionId] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{
    overall: { state: string; reason: string };
    decisions: VerificationDecision[];
    results: ResultRow[];
    runId: string;
  } | null>(null);

  async function onRun() {
    if (!projectId) {
      setError("Choose a project first.");
      return;
    }
    setPending(true);
    setError(null);
    const api = createApiClient(getSupabaseBrowserClient());
    const response = await api.runTenantIsolation(workspaceId, projectId, versionId || undefined);
    setPending(false);

    if (response.error) {
      setError(response.error.message);
      return;
    }
    setResult({
      overall: response.data.overall,
      decisions: response.data.decisions,
      results: response.data.results as unknown as ResultRow[],
      runId: response.data.run.id,
    });
    router.refresh();
  }

  return (
    <section className="panel p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="display-sub text-fog">Tenant isolation proof</h2>
          <p className="body-copy mt-1 max-w-xl text-[13px]">
            Seven deterministic scenarios executed against the bundled synthetic
            fixture. This proves the verification engine, not your application.
          </p>
        </div>
        <span className="chip chip-planned">synthetic fixture</span>
      </div>

      {error ? (
        <p role="alert" className="mt-3 border border-red-500/30 bg-red-500/10 px-3 py-2 font-mono text-[11px] text-red-200">
          {error}
        </p>
      ) : null}

      <div className="mt-4 flex flex-wrap items-end gap-3">
        <label className="block min-w-[200px]">
          <span className="mono-sm text-ash">Project</span>
          <select
            value={projectId}
            onChange={(event) => setProjectId(event.target.value)}
            className="mt-1 h-9 w-full border border-hairline bg-void px-2 font-mono text-[11.5px] text-fog outline-none"
          >
            {projects.length === 0 ? <option value="">No project</option> : null}
            {projects.map((project) => (
              <option key={project.id} value={project.id}>
                {project.name}
              </option>
            ))}
          </select>
        </label>
        <label className="block min-w-[220px]">
          <span className="mono-sm text-ash">Approved contract version (optional)</span>
          <select
            value={versionId}
            onChange={(event) => setVersionId(event.target.value)}
            className="mt-1 h-9 w-full border border-hairline bg-void px-2 font-mono text-[11.5px] text-fog outline-none"
          >
            <option value="">Latest approved for project</option>
            {versions.map((version) => (
              <option key={version.id} value={version.id}>
                {version.label}
              </option>
            ))}
          </select>
        </label>
        <button type="button" onClick={onRun} disabled={pending || !projectId} className="btn btn-primary h-9 px-3 disabled:opacity-50">
          {pending ? "Running…" : "Run proof"}
        </button>
      </div>

      {result ? (
        <div className="mt-4 space-y-4 border-t border-hairline pt-4">
          <div className="flex flex-wrap items-center gap-3">
            <Pill tone={REQUIREMENT_STATUS_TONE[result.overall.state] ?? "muted"}>
              {result.overall.state}
            </Pill>
            <span className="font-mono text-[11px] text-ash">{result.overall.reason}</span>
            <a
              href={`/app/verification/runs/${result.runId}`}
              className="mono-sm text-lavender hover:text-fog"
            >
              Open run
            </a>
          </div>

          <table className="w-full border-collapse text-left text-[12px]">
            <thead>
              <tr className="mono-sm text-ash">
                <th className="px-2 py-1.5 font-normal">Scenario</th>
                <th className="px-2 py-1.5 font-normal">Status</th>
                <th className="px-2 py-1.5 font-normal">Expected / actual</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-hairline">
              {result.results.map((row, index) => (
                <tr key={`${row.scenario_key}-${index}`}>
                  <td className="px-2 py-1.5 font-mono text-[10.5px] text-muted">
                    {row.scenario_key}
                  </td>
                  <td className="px-2 py-1.5">
                    <Pill tone={row.status === "passed" ? "live" : "danger"}>{row.status}</Pill>
                  </td>
                  <td className="px-2 py-1.5 font-mono text-[10.5px] text-ash">
                    {row.expected} / {row.actual}
                    {row.error_detail ? ` — ${row.error_detail}` : ""}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          {result.decisions.length > 0 ? (
            <div>
              <p className="mono-sm mb-1 text-ash">Requirement decisions</p>
              <ul className="space-y-1">
                {result.decisions.map((decision) => (
                  <li key={decision.requirement_key} className="flex items-center justify-between gap-3 font-mono text-[11px]">
                    <span className="text-muted">{decision.requirement_key}</span>
                    <Pill tone={REQUIREMENT_STATUS_TONE[decision.state] ?? "muted"}>
                      {decision.state}
                    </Pill>
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            <p className="font-mono text-[10.5px] text-ash">
              No contract version was attached, so no requirement decision can be made.
            </p>
          )}
        </div>
      ) : null}
    </section>
  );
}
