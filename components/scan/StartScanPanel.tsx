"use client";

import { useState } from "react";

import { AssessmentSourceForm } from "@/components/app/AssessmentSourceForm";
import { GitHubImportForm } from "@/components/app/GitHubImportForm";
import { UrlAssessmentForm } from "@/components/app/UrlAssessmentForm";
import { cn } from "@/lib/cn";

type Mode = "url" | "zip" | "github";

const MODES: Array<{ id: Mode; label: string; detail: string }> = [
  {
    id: "url",
    label: "Website URL",
    detail:
      "One authorised URL. The backend fetches it once, guards every redirect against SSRF and stores the observations as a completed scan.",
  },
  {
    id: "zip",
    label: "ZIP archive",
    detail:
      "A source archive is validated for traversal, symlinks, size and file count, stored server-side and scanned by the allowlisted registry.",
  },
  {
    id: "github",
    label: "GitHub repository",
    detail:
      "A read-only archive of one repository at a pinned commit, imported through the workspace's own GitHub App installation.",
  },
];

/**
 * Start an assessment without hunting through a project page: pick the project,
 * pick the source type, submit. Every mode calls the same backend endpoints the
 * project page uses, so nothing here is a separate implementation.
 */
export function StartScanPanel({
  workspaceId,
  projects,
}: {
  workspaceId: string;
  projects: Array<{ id: string; name: string; website_url: string | null }>;
}) {
  const [projectId, setProjectId] = useState(projects[0]?.id ?? "");
  const [mode, setMode] = useState<Mode>("url");

  const project = projects.find((row) => row.id === projectId) ?? null;
  const active = MODES.find((row) => row.id === mode) ?? MODES[0];

  return (
    <div className="space-y-4">
      <section className="panel p-5">
        <label className="block">
          <span className="mono-sm text-ash">Project</span>
          <select
            value={projectId}
            onChange={(event) => setProjectId(event.target.value)}
            className="mt-1 block h-10 w-full max-w-md border border-hairline bg-void px-3 font-mono text-[12px] text-fog outline-none focus:border-violet-bright/60"
          >
            {projects.map((row) => (
              <option key={row.id} value={row.id}>
                {row.name}
              </option>
            ))}
          </select>
        </label>

        <div className="mt-4 flex flex-wrap gap-2" role="tablist" aria-label="Source type">
          {MODES.map((row) => {
            const selected = row.id === mode;
            return (
              <button
                key={row.id}
                type="button"
                role="tab"
                aria-selected={selected}
                onClick={() => setMode(row.id)}
                className={cn(
                  "h-9 border px-3 font-mono text-[10px] uppercase tracking-[0.14em] transition-colors",
                  selected
                    ? "border-violet/50 bg-violet/15 text-lavender"
                    : "border-hairline text-muted hover:text-fog",
                )}
              >
                {row.label}
              </button>
            );
          })}
        </div>

        <p className="body-copy mt-3 max-w-2xl text-[13px]">{active.detail}</p>
      </section>

      {project ? (
        <div key={`${project.id}-${mode}`}>
          {mode === "url" ? (
            <UrlAssessmentForm
              workspaceId={workspaceId}
              projectId={project.id}
              defaultUrl={project.website_url}
            />
          ) : null}
          {mode === "zip" ? (
            <AssessmentSourceForm workspaceId={workspaceId} projectId={project.id} />
          ) : null}
          {mode === "github" ? (
            <GitHubImportForm workspaceId={workspaceId} projectId={project.id} />
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
