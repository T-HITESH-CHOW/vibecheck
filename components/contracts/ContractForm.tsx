"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { CONTRACT_CATEGORIES, STARTER_REQUIREMENTS } from "@/lib/contracts";
import { createApiClient, type ContractRequirementInput } from "@/lib/api/client";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

type Row = ContractRequirementInput & { globsText: string };

const blank = (): Row => ({
  key: "",
  category: "tenant_isolation",
  title: "",
  statement: "",
  severity: "high",
  component_globs: [],
  globsText: "",
});

export function ContractForm({
  workspaceId,
  projects,
}: {
  workspaceId: string;
  projects: Array<{ id: string; name: string }>;
}) {
  const router = useRouter();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [projectId, setProjectId] = useState("");
  const [rows, setRows] = useState<Row[]>([blank()]);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const update = (index: number, patch: Partial<Row>) => {
    setRows((current) => current.map((row, i) => (i === index ? { ...row, ...patch } : row)));
  };

  function addTemplate() {
    const templates = STARTER_REQUIREMENTS.filter(
      (template) => !rows.some((row) => row.key === template.key),
    );
    if (!templates.length) return;
    setRows((current) => [
      ...current.filter((row) => row.key.trim() !== "" || row.title.trim() !== ""),
      ...templates.map((template) => ({
        ...template,
        component_globs: template.component_globs,
        globsText: template.component_globs.join(", "),
      })),
    ]);
  }

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    setError(null);

    const requirements: ContractRequirementInput[] = rows.map((row) => ({
      key: row.key.trim(),
      category: row.category,
      title: row.title.trim(),
      statement: row.statement.trim(),
      severity: row.severity,
      component_globs: row.globsText
        .split(",")
        .map((part) => part.trim())
        .filter(Boolean),
      ...(row.scenario ? { scenario: row.scenario } : {}),
    }));

    const api = createApiClient(getSupabaseBrowserClient());
    const response = await api.createContract(workspaceId, {
      project_id: projectId || null,
      name: name.trim(),
      description: description.trim(),
      requirements,
    });
    setPending(false);

    if (response.error) {
      setError(response.error.message);
      return;
    }
    router.push(`/app/contracts/${response.data.contract.id}`);
    router.refresh();
  }

  return (
    <form onSubmit={onSubmit} className="panel space-y-4 p-6">
      <div>
        <h2 className="display-sub text-fog">Create a contract</h2>
        <p className="body-copy mt-1 text-[13px]">
          A contract starts as a draft. AI may suggest requirements later; only a
          human approves them, and an approved version is immutable.
        </p>
      </div>

      {error ? (
        <p role="alert" className="border border-red-500/30 bg-red-500/10 px-3 py-2 font-mono text-[11px] leading-relaxed text-red-200">
          {error}
        </p>
      ) : null}

      <div className="grid gap-3 sm:grid-cols-2">
        <label className="block">
          <span className="mono-sm text-ash">Contract name</span>
          <input
            required
            minLength={3}
            maxLength={120}
            value={name}
            onChange={(event) => setName(event.target.value)}
            placeholder="Billing access controls"
            className="mt-1 h-10 w-full border border-hairline bg-void px-3 font-mono text-[12px] text-fog outline-none focus:border-violet-bright/60"
          />
        </label>
        <label className="block">
          <span className="mono-sm text-ash">Project (optional)</span>
          <select
            value={projectId}
            onChange={(event) => setProjectId(event.target.value)}
            className="mt-1 h-10 w-full border border-hairline bg-void px-2 font-mono text-[12px] text-fog outline-none focus:border-violet-bright/60"
          >
            <option value="">Workspace-wide</option>
            {projects.map((project) => (
              <option key={project.id} value={project.id}>
                {project.name}
              </option>
            ))}
          </select>
        </label>
      </div>

      <label className="block">
        <span className="mono-sm text-ash">Description (optional)</span>
        <textarea
          rows={2}
          value={description}
          onChange={(event) => setDescription(event.target.value)}
          className="mt-1 w-full border border-hairline bg-void px-3 py-2 font-mono text-[12px] text-fog outline-none focus:border-violet-bright/60"
        />
      </label>

      <div className="flex items-center justify-between">
        <span className="mono text-ash">Requirements</span>
        <button type="button" onClick={addTemplate} className="btn btn-outline h-8 px-3">
          Add starter requirements
        </button>
      </div>

      {rows.map((row, index) => (
        <fieldset key={index} className="space-y-2 border border-hairline p-3">
          <div className="flex items-center justify-between">
            <legend className="mono-sm text-ash">Requirement {index + 1}</legend>
            <button
              type="button"
              onClick={() => setRows((current) => current.filter((_, i) => i !== index))}
              disabled={rows.length === 1}
              className="mono-sm text-ash hover:text-red-300 disabled:opacity-40"
            >
              Remove
            </button>
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            <input
              required
              value={row.key}
              onChange={(event) => update(index, { key: event.target.value })}
              placeholder="tenant.records.isolated"
              className="h-9 border border-hairline bg-void px-2 font-mono text-[11.5px] text-fog outline-none"
            />
            <select
              value={row.category}
              onChange={(event) => update(index, { category: event.target.value })}
              className="h-9 border border-hairline bg-void px-2 font-mono text-[11.5px] text-fog outline-none"
            >
              {CONTRACT_CATEGORIES.map((category) => (
                <option key={category.id} value={category.id}>
                  {category.label}
                  {category.verifiable ? "" : " · no tool"}
                </option>
              ))}
            </select>
            <input
              required
              value={row.title}
              onChange={(event) => update(index, { title: event.target.value })}
              placeholder="Records are isolated per workspace"
              className="h-9 border border-hairline bg-void px-2 font-mono text-[11.5px] text-fog outline-none sm:col-span-2"
            />
            <textarea
              required
              rows={2}
              value={row.statement}
              onChange={(event) => update(index, { statement: event.target.value })}
              placeholder="State what must be true."
              className="border border-hairline bg-void px-2 py-1.5 font-mono text-[11.5px] text-fog outline-none sm:col-span-2"
            />
            <select
              value={row.severity}
              onChange={(event) =>
                update(index, { severity: event.target.value as Row["severity"] })
              }
              className="h-9 border border-hairline bg-void px-2 font-mono text-[11.5px] text-fog outline-none"
            >
              <option value="critical">critical</option>
              <option value="high">high</option>
              <option value="medium">medium</option>
              <option value="low">low</option>
            </select>
            <input
              value={row.globsText}
              onChange={(event) => update(index, { globsText: event.target.value })}
              placeholder="app/api/**/*.ts, middleware.ts"
              className="h-9 border border-hairline bg-void px-2 font-mono text-[11.5px] text-fog outline-none"
            />
          </div>
        </fieldset>
      ))}

      <div className="flex flex-wrap items-center gap-3">
        <button type="button" onClick={() => setRows((current) => [...current, blank()])} className="btn btn-outline h-9 px-3">
          Add requirement
        </button>
        <button type="submit" disabled={pending} className="btn btn-primary h-9 px-4 disabled:opacity-50">
          {pending ? "Creating…" : "Create draft"}
        </button>
      </div>
    </form>
  );
}
