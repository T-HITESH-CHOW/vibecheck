import Link from "next/link";
import { notFound } from "next/navigation";

import { FrameworkPanel } from "@/components/omniroute/FrameworkPanel";
import { AssessmentSourceForm } from "@/components/app/AssessmentSourceForm";
import { DeleteProjectButton } from "@/components/app/DeleteProjectButton";
import { FixNowButton } from "@/components/app/FixNowButton";
import { GitHubImportForm } from "@/components/app/GitHubImportForm";
import { UrlAssessmentForm } from "@/components/app/UrlAssessmentForm";
import {
  EmptyState,
  PageHeader,
  Pill,
  SetupNotice,
} from "@/components/app/ui";
import { can, requireSession } from "@/lib/data/context";

export const metadata = { title: "Project" };

type Project = {
  id: string;
  name: string;
  description: string | null;
  project_type: string;
  website_url: string | null;
  repository_url: string | null;
  created_at: string;
};

type ScanRow = {
  id: string;
  status: string;
  created_at: string;
  findings_total: number | null;
};

export default async function ProjectDetailPage({
  params,
  searchParams,
}: {
  params: Promise<{ projectId: string }>;
  searchParams: Promise<{ setup?: string }>;
}) {
  const { projectId } = await params;
  const { setup } = await searchParams;
  const { supabase, workspace, role } = await requireSession();
  if (!workspace) return null;

  const { data, error } = await supabase
    .from("projects")
    .select(
      "id, name, description, project_type, website_url, repository_url, created_at",
    )
    .eq("id", projectId)
    .eq("workspace_id", workspace.id)
    .maybeSingle();

  if (error) {
    return <SetupNotice detail={error.message} />;
  }
  if (!data) notFound();

  const project = data as unknown as Project;

  const [{ data: scanData }, { data: openFindingData }] = await Promise.all([
    supabase
      .from("scans")
      .select("id, status, created_at, findings_total")
      .eq("project_id", project.id)
      .order("created_at", { ascending: false })
      .limit(10),
    supabase
      .from("findings")
      .select("id, title, severity, status, file_path")
      .eq("project_id", project.id)
      .in("status", ["open", "triaged", "under_review", "still_present"])
      .order("created_at", { ascending: false })
      .limit(6),
  ]);

  const scans = (scanData ?? []) as unknown as ScanRow[];
  const openFindings = (openFindingData ?? []) as unknown as Array<{
    id: string;
    title: string;
    severity: string;
    status: string;
    file_path: string | null;
  }>;

  return (
    <div>
      <PageHeader
        eyebrow={project.project_type.replace(/_/g, " ")}
        title={project.name}
        description={
          project.description ??
          "No description stored for this project yet."
        }
        actions={
          <>
            <Link href="/app/scans/new" className="btn btn-primary h-9 px-3">
              Start assessment
            </Link>
            <Link
              href={`/app/findings?projectId=${project.id}`}
              className="btn btn-outline h-9 px-3"
            >
              Findings
            </Link>
            <Link href="/app/reports" className="btn btn-outline h-9 px-3">
              Reports
            </Link>
            <Link
              href={`/app/graph?projectId=${project.id}`}
              className="btn btn-outline h-9 px-3"
            >
              Security graph
            </Link>
            <Link
              href={`/app/projects/${project.id}/ai`}
              className="btn btn-outline h-9 px-3"
            >
              AI overview
            </Link>
          </>
        }
      />

      {setup === "1" ? (
        <div className="mb-5 border border-lavender/30 bg-violet/10 px-4 py-3">
          <p className="mono-sm text-lavender">Project created</p>
          <p className="body-copy mt-1 text-[13px]">
            Add the source you want assessed below — a ZIP archive, a single URL or
            a GitHub repository. No run exists until you submit one.
          </p>
        </div>
      ) : null}

      <nav
        aria-label="Project sections"
        className="mb-6 flex flex-wrap gap-2 border-b border-hairline pb-3"
      >
        {[
          { href: "#assess", label: "Assess" },
          { href: "#findings", label: "Findings" },
          { href: "#history", label: "History" },
          { href: "#target", label: "Target" },
          { href: "/app/github", label: "GitHub" },
          { href: "/app/omniroute", label: "OmniRoute" },
          { href: "#settings", label: "Settings" },
        ].map((item) =>
          item.href.startsWith("#") ? (
            <a
              key={item.label}
              href={item.href}
              className="h-8 border border-hairline px-3 font-mono text-[10px] uppercase leading-[30px] tracking-[0.14em] text-muted hover:text-fog"
            >
              {item.label}
            </a>
          ) : (
            <Link
              key={item.label}
              href={item.href}
              className="h-8 border border-hairline px-3 font-mono text-[10px] uppercase leading-[30px] tracking-[0.14em] text-muted hover:text-fog"
            >
              {item.label}
            </Link>
          ),
        )}
      </nav>

      <div className="grid gap-5 lg:grid-cols-[1.15fr_1fr]">
        <div className="space-y-5">
          <section id="assess" className="scroll-mt-24 space-y-4">
            <h2 className="mono text-ash">Start an assessment</h2>
            <p className="body-copy text-[13px]">
              Three sources feed the same scanner registry. Pick one: a ZIP of the
              source tree, a single authorised URL, or a repository through your
              GitHub App installation.
            </p>
          </section>

          {can(role, "developer") ? (
            <>
              <AssessmentSourceForm
                workspaceId={workspace.id}
                projectId={project.id}
              />
              <UrlAssessmentForm
                workspaceId={workspace.id}
                projectId={project.id}
                defaultUrl={project.website_url}
              />
              <GitHubImportForm
                workspaceId={workspace.id}
                projectId={project.id}
              />
            </>
          ) : (
            <div className="panel p-5">
              <p className="mono-sm text-ash">Read-only role</p>
              <p className="body-copy mt-2 text-[13px]">
                Your role can view assessments but not start them. Ask an owner or
                admin for developer access.
              </p>
            </div>
          )}

          <section id="findings" className="scroll-mt-24">
            <div className="mb-3 flex items-center justify-between gap-2">
              <h2 className="mono text-ash">Open findings</h2>
              <Link
                href={`/app/findings?projectId=${project.id}`}
                className="mono-sm text-lavender hover:text-fog"
              >
                All findings
              </Link>
            </div>
            {openFindings.length === 0 ? (
              <EmptyState
                title="No open finding is stored for this project"
                body="Findings appear here after an assessment stores them. An empty list is not a clean bill of health — run an assessment to produce evidence."
              />
            ) : (
              <ul className="panel divide-y divide-hairline">
                {openFindings.map((row) => (
                  <li key={row.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
                    <div className="min-w-0">
                      <Link
                        href={`/app/findings/${row.id}`}
                        className="text-[13px] text-fog hover:text-lavender"
                      >
                        {row.title}
                      </Link>
                      <p className="mt-0.5 font-mono text-[10px] text-ash">
                        {row.severity} · {row.status.replace(/_/g, " ")}
                        {row.file_path ? ` · ${row.file_path}` : " · no source location"}
                      </p>
                    </div>
                    <FixNowButton
                      findingId={row.id}
                      compact
                      eligible={Boolean(row.file_path)}
                      reason="No stored source location, so there is no file to patch."
                    />
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section id="history" className="scroll-mt-24">
            <h2 className="mono mb-3 text-ash">Assessment history</h2>
            {scans.length === 0 ? (
              <EmptyState
                title="This project has not been assessed"
                body="Upload a source archive above. Only runs that the backend actually accepted appear in this list."
              />
            ) : (
              <ul className="panel divide-y divide-hairline">
                {scans.map((scan) => (
                  <li
                    key={scan.id}
                    className="flex items-center justify-between gap-3 px-4 py-3"
                  >
                    <Link
                      href={`/app/scans/${scan.id}`}
                      className="font-mono text-[11.5px] text-fog hover:text-lavender"
                    >
                      {scan.id.slice(0, 8)}
                      <span className="ml-3 text-ash">
                        {new Date(scan.created_at).toLocaleString()}
                      </span>
                    </Link>
                    <div className="flex items-center gap-3">
                      <span className="font-mono text-[10.5px] text-ash">
                        {scan.findings_total ?? 0} findings
                      </span>
                      <Pill
                        tone={
                          scan.status === "completed"
                            ? "live"
                            : scan.status === "failed"
                              ? "danger"
                              : "warn"
                        }
                      >
                        {scan.status}
                      </Pill>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>

        <aside className="space-y-4">
          <section id="target" className="panel scroll-mt-24 p-5">
            <h2 className="mono mb-3 text-ash">Target</h2>
            <dl className="space-y-2 font-mono text-[11.5px]">
              <div className="flex justify-between gap-4">
                <dt className="text-ash">Type</dt>
                <dd className="text-muted">{project.project_type.replace(/_/g, " ")}</dd>
              </div>
              <div className="flex justify-between gap-4">
                <dt className="text-ash">Website</dt>
                <dd className="truncate text-muted">
                  {project.website_url ?? "not set"}
                </dd>
              </div>
              <div className="flex justify-between gap-4">
                <dt className="text-ash">Repository</dt>
                <dd className="truncate text-muted">
                  {project.repository_url ?? "not set"}
                </dd>
              </div>
              <div className="flex justify-between gap-4">
                <dt className="text-ash">Created</dt>
                <dd className="text-muted">
                  {new Date(project.created_at).toLocaleDateString()}
                </dd>
              </div>
            </dl>
          </section>

          <FrameworkPanel projectId={project.id} />

          <section className="panel p-5">
            <h2 className="mono mb-2 text-ash">What runs</h2>
            <p className="font-mono text-[11px] leading-relaxed text-ash">
              Source assessments run the allowlisted scanner registry (Semgrep,
              Gitleaks, OSV-Scanner and the built-in checks). The run page lists
              exactly which tools executed, which were skipped and why.
            </p>
          </section>

          <section id="settings" className="panel scroll-mt-24 p-5">
            <h2 className="mono mb-2 text-ash">Project settings</h2>
            <dl className="space-y-1.5 font-mono text-[10.5px] text-ash">
              <div className="flex justify-between gap-3">
                <dt>Project id</dt>
                <dd className="text-muted">{project.id.slice(0, 8)}</dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt>Created</dt>
                <dd className="text-muted">
                  {new Date(project.created_at).toLocaleDateString()}
                </dd>
              </div>
            </dl>
            {can(role, "admin") ? (
              <div className="mt-4 border-t border-hairline pt-4">
                <p className="mb-2 font-mono text-[10px] leading-relaxed text-ash">
                  Deleting removes the project with its sources, assessments,
                  findings and reports. Only owners and admins can do this.
                </p>
                <DeleteProjectButton projectId={project.id} />
              </div>
            ) : (
              <p className="mt-3 font-mono text-[10px] text-ash">
                Only owners and admins can delete a project.
              </p>
            )}
          </section>
        </aside>
      </div>
    </div>
  );
}
