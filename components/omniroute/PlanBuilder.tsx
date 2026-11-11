"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { Pill } from "@/components/app/ui";
import { createApiClient, type PlanStepRecord } from "@/lib/api/client";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

type ExecutionView = {
  step_id: string;
  tool: string;
  status: string;
  attempts: number;
  detail: string;
  error: string | null;
};

export function PlanBuilder({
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
  const [versionId, setVersionId] = useState(versions[0]?.id ?? "");
  const [objective, setObjective] = useState("Verify the approved security contract.");
  const [changedFiles, setChangedFiles] = useState("");
  const [allowModel, setAllowModel] = useState(false);
  const [pending, setPending] = useState<"plan" | "execute" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [planId, setPlanId] = useState<string | null>(null);
  const [steps, setSteps] = useState<PlanStepRecord[]>([]);
  const [notes, setNotes] = useState<string[]>([]);
  const [unsupported, setUnsupported] = useState<Array<{ category: string }>>([]);
  const [source, setSource] = useState("");
  const [executions, setExecutions] = useState<ExecutionView[]>([]);

  async function onCreate() {
    if (!projectId) {
      setError("Choose a project first.");
      return;
    }
    setPending("plan");
    setError(null);
    setExecutions([]);
    const api = createApiClient(getSupabaseBrowserClient());
    const response = await api.createPlan(workspaceId, {
      project_id: projectId,
      objective,
      contract_version_id: versionId || null,
      changed_files: changedFiles
        .split(/[\n,]/)
        .map((item) => item.trim())
        .filter(Boolean),
      allow_model: allowModel,
    });
    setPending(null);
    if (response.error) {
      setError(response.error.message);
      return;
    }
    setPlanId(response.data.plan.id);
    setSteps(response.data.plan.plan.steps ?? []);
    setNotes(response.data.plan.plan.notes ?? []);
    setUnsupported(response.data.plan.plan.unsupported ?? []);
    setSource(response.data.plan.source);
    router.refresh();
  }

  async function onExecute() {
    if (!planId) return;
    setPending("execute");
    setError(null);
    const api = createApiClient(getSupabaseBrowserClient());
    const response = await api.executePlan(planId);
    setPending(null);
    if (response.error) {
      setError(response.error.message);
      return;
    }
    setExecutions(response.data.executions as unknown as ExecutionView[]);
    router.refresh();
  }

  return (
    <section className="panel p-5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="display-sub text-fog">Assessment plan</h2>
          <p className="body-copy mt-1 max-w-xl text-[13px]">
            Built from the approved contract, the detected stack and the tools that
            are actually installed. A model may reorder steps when configured; it
            cannot add a tool or claim a result.
          </p>
        </div>
        <span className="chip chip-planned">deterministic first</span>
      </div>

      {error ? (
        <p role="alert" className="mt-3 border border-red-500/30 bg-red-500/10 px-3 py-2 font-mono text-[11px] leading-relaxed text-red-200">
          {error}
        </p>
      ) : null}

      <div className="mt-4 grid gap-3 sm:grid-cols-2">
        <label className="block">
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
        <label className="block">
          <span className="mono-sm text-ash">Contract version</span>
          <select
            value={versionId}
            onChange={(event) => setVersionId(event.target.value)}
            className="mt-1 h-9 w-full border border-hairline bg-void px-2 font-mono text-[11.5px] text-fog outline-none"
          >
            <option value="">Latest approved</option>
            {versions.map((version) => (
              <option key={version.id} value={version.id}>
                {version.label}
              </option>
            ))}
          </select>
        </label>
        <label className="block sm:col-span-2">
          <span className="mono-sm text-ash">Objective</span>
          <input
            value={objective}
            onChange={(event) => setObjective(event.target.value)}
            className="mt-1 h-9 w-full border border-hairline bg-void px-2 font-mono text-[11.5px] text-fog outline-none"
          />
        </label>
        <label className="block sm:col-span-2">
          <span className="mono-sm text-ash">Changed files (optional, one per line)</span>
          <textarea
            rows={2}
            value={changedFiles}
            onChange={(event) => setChangedFiles(event.target.value)}
            placeholder="app/api/records/read.ts"
            className="mt-1 w-full border border-hairline bg-void px-2 py-1.5 font-mono text-[11.5px] text-fog outline-none"
          />
        </label>
      </div>

      <label className="mt-3 flex items-start gap-2 font-mono text-[10.5px] leading-relaxed text-ash">
        <input
          type="checkbox"
          checked={allowModel}
          onChange={(event) => setAllowModel(event.target.checked)}
          className="mt-0.5 accent-violet-bright"
        />
        <span>
          Allow OmniRoute model assistance. Only technology names, tool ids,
          requirement titles and changed file paths are sent — never file contents.
        </span>
      </label>

      <div className="mt-4 flex flex-wrap gap-2">
        <button type="button" onClick={onCreate} disabled={pending !== null || !projectId} className="btn btn-primary h-9 px-3 disabled:opacity-50">
          {pending === "plan" ? "Planning…" : "Create plan"}
        </button>
        <button type="button" onClick={onExecute} disabled={pending !== null || !planId} className="btn btn-outline h-9 px-3 disabled:opacity-50">
          {pending === "execute" ? "Executing…" : "Execute plan"}
        </button>
      </div>

      {steps.length > 0 ? (
        <div className="mt-4 space-y-3 border-t border-hairline pt-4">
          <div className="flex flex-wrap items-center gap-2">
            <span className="mono-sm text-ash">Plan source: {source}</span>
            {planId ? <span className="mono-sm text-ash">· {planId.slice(0, 8)}</span> : null}
          </div>
          <ol className="space-y-2">
            {steps.map((step, index) => (
              <li key={step.id} className="border border-hairline p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-[11.5px] text-fog">
                    {String(index + 1).padStart(2, "0")} · {step.tool}
                  </span>
                  <Pill tone={step.available ? "live" : "muted"}>
                    {step.available ? "available" : "unavailable"}
                  </Pill>
                </div>
                <p className="mt-1 font-mono text-[10.5px] leading-relaxed text-ash">{step.reason}</p>
                {step.depends_on.length > 0 ? (
                  <p className="mt-1 font-mono text-[9.5px] text-ash">
                    depends on {step.depends_on.join(", ")}
                  </p>
                ) : null}
              </li>
            ))}
          </ol>
          {unsupported.length > 0 ? (
            <div className="border border-amber-400/30 bg-amber-400/5 p-3">
              <p className="mono-sm text-amber-200">Unsupported requirements</p>
              <ul className="mt-1 space-y-1 font-mono text-[10.5px] text-ash">
                {unsupported.map((item) => (
                  <li key={item.category}>· {item.category} — no registered tool can verify it.</li>
                ))}
              </ul>
            </div>
          ) : null}
          {notes.length > 0 ? (
            <ul className="space-y-1 font-mono text-[10px] text-ash">
              {notes.map((note) => (
                <li key={note}>· {note}</li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}

      {executions.length > 0 ? (
        <div className="mt-4 border-t border-hairline pt-4">
          <p className="mono-sm mb-2 text-ash">Execution records</p>
          <ul className="space-y-1.5">
            {executions.map((execution) => (
              <li key={execution.step_id} className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <p className="font-mono text-[11px] text-fog">{execution.tool}</p>
                  <p className="font-mono text-[10px] text-ash">
                    {execution.detail}
                    {execution.error ? ` — ${execution.error}` : ""}
                  </p>
                </div>
                <Pill
                  tone={
                    execution.status === "completed"
                      ? "live"
                      : execution.status === "failed" || execution.status === "timeout"
                        ? "danger"
                        : "muted"
                  }
                >
                  {execution.status}
                </Pill>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </section>
  );
}
