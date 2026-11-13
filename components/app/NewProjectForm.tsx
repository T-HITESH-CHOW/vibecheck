"use client";

import Link from "next/link";
import { useActionState, useEffect, useState } from "react";

import { Alert } from "@/components/auth/AuthCard";
import { AssessmentSourceForm } from "@/components/app/AssessmentSourceForm";
import { GitHubImportForm } from "@/components/app/GitHubImportForm";
import { UrlAssessmentForm } from "@/components/app/UrlAssessmentForm";
import { cn } from "@/lib/cn";
import { createProjectAction, type ActionResult } from "@/lib/actions";

const TYPES = [
  { value: "web_app", label: "Web application" },
  { value: "api", label: "API / service" },
  { value: "full_stack", label: "Full stack" },
  { value: "static_site", label: "Static site" },
  { value: "mobile_backend", label: "Mobile backend" },
];

type Source = "url" | "zip" | "github";

const SOURCES: Array<{ id: Source; label: string; detail: string }> = [
  {
    id: "url",
    label: "Website URL",
    detail:
      "Assess one URL you own. The backend fetches it once, guards every redirect and stores the observations as a completed run.",
  },
  {
    id: "zip",
    label: "ZIP archive",
    detail:
      "Upload the source tree. It is validated, stored server-side and scanned by the installed scanner registry.",
  },
  {
    id: "github",
    label: "GitHub repository",
    detail:
      "Import a repository through the workspace's GitHub App installation. Repository contents are read once and assessed.",
  },
];

/**
 * Project creation is two steps because a project without a source can do
 * nothing: details first, then the source that will actually be assessed. Both
 * steps call the same backend endpoints the project page uses.
 */
export function NewProjectForm({
  workspaces,
  activeWorkspaceId,
}: {
  workspaces: Array<{ id: string; name: string; kind: string }>;
  activeWorkspaceId: string;
}) {
  const [state, formAction, pending] = useActionState<ActionResult | null, FormData>(
    createProjectAction,
    null,
  );

  const [created, setCreated] = useState<{ id: string; workspaceId: string } | null>(
    null,
  );
  const [source, setSource] = useState<Source>("url");
  const [websiteUrl, setWebsiteUrl] = useState("");

  useEffect(() => {
    if (state?.ok && state.projectId && state.workspaceId) {
      setCreated({ id: state.projectId, workspaceId: state.workspaceId });
    }
  }, [state]);

  if (created) {
    const active = SOURCES.find((row) => row.id === source) ?? SOURCES[0];
    return (
      <div className="space-y-4">
        <div className="border border-lavender/30 bg-violet/10 px-4 py-3">
          <p className="mono-sm text-lavender">Project created</p>
          <p className="body-copy mt-1 text-[13px]">
            Add the source you want assessed now, or open the project and do it
            later — nothing runs until you submit a target.
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            <Link
              href={`/app/projects/${created.id}`}
              className="btn btn-primary h-9 px-3"
            >
              Open project dashboard
            </Link>
            <Link
              href={`/app/projects/${created.id}?setup=1`}
              className="btn btn-outline h-9 px-3"
            >
              Sources &amp; integrations
            </Link>
          </div>
        </div>

        <section className="panel p-5">
          <h2 className="display-sub text-fog">Choose the assessment source</h2>
          <div className="mt-3 flex flex-wrap gap-2" role="tablist" aria-label="Source">
            {SOURCES.map((row) => (
              <button
                key={row.id}
                type="button"
                role="tab"
                aria-selected={row.id === source}
                onClick={() => setSource(row.id)}
                className={cn(
                  "h-9 border px-3 font-mono text-[10px] uppercase tracking-[0.14em]",
                  row.id === source
                    ? "border-violet/50 bg-violet/15 text-lavender"
                    : "border-hairline text-muted hover:text-fog",
                )}
              >
                {row.label}
              </button>
            ))}
          </div>
          <p className="body-copy mt-3 text-[13px]">{active.detail}</p>
          {source === "github" ? (
            <div className="mt-2 flex flex-wrap items-center gap-3 font-mono text-[10.5px] text-ash">
              <a
                href={`/api/integrations/github/install?workspace=${created.workspaceId}`}
                className="btn btn-outline h-8 px-3 text-[10px] uppercase tracking-[0.14em]"
              >
                Connect GitHub
              </a>
              <span>
                Repository access comes from a GitHub App installation for this
                workspace.{" "}
                <Link
                  href="/app/settings#github"
                  className="text-lavender hover:underline"
                >
                  Manage the connection
                </Link>
                .
              </span>
            </div>
          ) : null}
        </section>

        <div key={`${created.id}-${source}`}>
          {source === "url" ? (
            <UrlAssessmentForm
              workspaceId={created.workspaceId}
              projectId={created.id}
              defaultUrl={websiteUrl}
            />
          ) : null}
          {source === "zip" ? (
            <AssessmentSourceForm
              workspaceId={created.workspaceId}
              projectId={created.id}
            />
          ) : null}
          {source === "github" ? (
            <GitHubImportForm
              workspaceId={created.workspaceId}
              projectId={created.id}
            />
          ) : null}
        </div>
      </div>
    );
  }

  return (
    <form action={formAction} className="space-y-5">
      {state && !state.ok && state.message ? <Alert>{state.message}</Alert> : null}

      <div>
        <label htmlFor="name" className="mono-sm mb-2 block text-ash">
          Project name
        </label>
        <input
          id="name"
          name="name"
          required
          minLength={2}
          maxLength={120}
          placeholder="Customer portal"
          className="h-11 w-full border border-hairline bg-void px-3 text-[14px] text-fog outline-none placeholder:text-ash focus:border-lavender/60"
        />
      </div>

      <div>
        <label htmlFor="description" className="mono-sm mb-2 block text-ash">
          Description (optional)
        </label>
        <textarea
          id="description"
          name="description"
          rows={3}
          maxLength={2000}
          placeholder="What the application does and what matters about it."
          className="w-full border border-hairline bg-void px-3 py-2 text-[13.5px] leading-relaxed text-fog outline-none placeholder:text-ash focus:border-lavender/60"
        />
      </div>

      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <label htmlFor="workspace_id" className="mono-sm mb-2 block text-ash">
            Workspace
          </label>
          <select
            id="workspace_id"
            name="workspace_id"
            defaultValue={activeWorkspaceId}
            className="h-11 w-full border border-hairline bg-void px-3 font-mono text-[12.5px] text-fog"
          >
            {workspaces.map((workspace) => (
              <option key={workspace.id} value={workspace.id}>
                {workspace.name}
                {workspace.kind === "agency" ? " · agency" : ""}
              </option>
            ))}
          </select>
          <span className="mt-1 block font-mono text-[10px] text-ash">
            The project and your active workspace both move here.
          </span>
        </div>

        <div>
          <label htmlFor="project_type" className="mono-sm mb-2 block text-ash">
            Type
          </label>
          <select
            id="project_type"
            name="project_type"
            defaultValue="web_app"
            className="h-11 w-full border border-hairline bg-void px-3 font-mono text-[12.5px] text-fog"
          >
            {TYPES.map((t) => (
              <option key={t.value} value={t.value}>
                {t.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <label htmlFor="website_url" className="mono-sm mb-2 block text-ash">
            Website URL (optional)
          </label>
          <input
            id="website_url"
            name="website_url"
            type="url"
            value={websiteUrl}
            onChange={(event) => setWebsiteUrl(event.target.value)}
            placeholder="https://app.example.com"
            className="h-11 w-full border border-hairline bg-void px-3 font-mono text-[12px] text-fog outline-none placeholder:text-ash focus:border-lavender/60"
          />
          <span className="mt-1 block font-mono text-[10px] text-ash">
            Pre-fills the URL assessment in the next step.
          </span>
        </div>
        <div>
          <label htmlFor="repository_url" className="mono-sm mb-2 block text-ash">
            Repository URL (optional)
          </label>
          <input
            id="repository_url"
            name="repository_url"
            type="url"
            placeholder="https://github.com/org/repo"
            className="h-11 w-full border border-hairline bg-void px-3 font-mono text-[12px] text-fog outline-none placeholder:text-ash focus:border-lavender/60"
          />
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-3 border-t border-hairline pt-5">
        <button
          type="submit"
          disabled={pending}
          className="btn btn-primary disabled:opacity-60"
        >
          {pending ? "Creating…" : "Create project"}
        </button>
        <span className="font-mono text-[10.5px] text-ash">
          Next: attach a URL, a ZIP archive or a GitHub repository.
        </span>
      </div>
    </form>
  );
}
