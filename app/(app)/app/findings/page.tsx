import Link from "next/link";

import {
  DataTable,
  EmptyState,
  PageHeader,
  Pill,
  SeverityDot,
  SetupNotice,
  Td,
  Th,
} from "@/components/app/ui";
import { FixNowButton } from "@/components/app/FixNowButton";
import { requireSession } from "@/lib/data/context";

export const metadata = { title: "Findings" };

const SEVERITIES = ["critical", "high", "medium", "low", ""] as const;
const OPEN_STATES = [
  "open",
  "triaged",
  "under_review",
  "ready_for_verification",
  "still_present",
] as const;

type FindingRow = {
  id: string;
  severity: string;
  status: string;
  title: string;
  scanner: string;
  confidence: string;
  file_path: string | null;
  line_start: number | null;
  created_at: string;
  projects: { name: string } | { name: string }[] | null;
};

const PAGE_SIZE = 50;

export default async function FindingsPage({
  searchParams,
}: {
  searchParams: Promise<{
    severity?: string;
    status?: string;
    projectId?: string;
    page?: string;
  }>;
}) {
  const { severity, status, projectId, page: pageParam } = await searchParams;
  const { supabase, workspace } = await requireSession();
  if (!workspace) return null;

  // Paging matters for real workspaces: a scanner can store hundreds of
  // findings, and fetching all of them made the page slow and the payload big.
  const page = Math.max(0, Number.parseInt(pageParam ?? "0", 10) || 0);
  const from = page * PAGE_SIZE;

  let query = supabase
    .from("findings")
    .select(
      "id, severity, status, title, scanner, confidence, file_path, line_start, created_at, projects(name)",
      { count: "exact" },
    )
    .eq("workspace_id", workspace.id)
    .order("created_at", { ascending: false })
    .range(from, from + PAGE_SIZE - 1);

  if (severity && SEVERITIES.includes(severity as (typeof SEVERITIES)[number])) {
    query = query.eq("severity", severity);
  }
  if (status) query = query.eq("status", status);
  if (projectId) query = query.eq("project_id", projectId);

  // The rows and the filter's project list are independent; awaiting them in
  // sequence added a full round trip to every filter click.
  const [{ data, error, count }, { data: projectData }] = await Promise.all([
    query,
    supabase
      .from("projects")
      .select("id, name")
      .eq("workspace_id", workspace.id)
      .order("name", { ascending: true }),
  ]);
  const findings = (data ?? []) as unknown as FindingRow[];

  const projects = (projectData ?? []) as unknown as Array<{ id: string; name: string }>;
  const total = count ?? findings.length;
  const hasNext = from + findings.length < total;

  const pageHref = (nextPage: number) => {
    const params = new URLSearchParams();
    if (severity) params.set("severity", severity);
    if (status) params.set("status", status);
    if (projectId) params.set("projectId", projectId);
    if (nextPage > 0) params.set("page", String(nextPage));
    const qs = params.toString();
    return `/app/findings${qs ? `?${qs}` : ""}`;
  };

  const buildHref = (nextSeverity: string) => {
    const params = new URLSearchParams();
    if (nextSeverity) params.set("severity", nextSeverity);
    if (status) params.set("status", status);
    if (projectId) params.set("projectId", projectId);
    const qs = params.toString();
    return `/app/findings${qs ? `?${qs}` : ""}`;
  };

  return (
    <div>
      <PageHeader
        eyebrow="Findings"
        title="Stored findings"
        description="One row per normalized scanner finding. Severity is stored; confidence and verification state live on the finding page so the two are never conflated."
        actions={
          <Link
            href={status ? `/app/findings?severity=${severity ?? ""}` : `/app/findings?status=open`}
            className="btn btn-outline h-9 px-3"
          >
            {status ? "Show all states" : "Show open only"}
          </Link>
        }
      />

      <nav aria-label="Severity filter" className="mb-5 flex flex-wrap gap-2">
        <Link
          href={buildHref("")}
          className={`mono-sm border px-2.5 py-1.5 ${
            !severity ? "border-lavender/50 text-lavender" : "border-hairline text-ash hover:text-fog"
          }`}
        >
          All
        </Link>
        {SEVERITIES.filter(Boolean).map((level) => (
          <Link
            key={level}
            href={buildHref(level)}
            className={`mono-sm border px-2.5 py-1.5 ${
              severity === level
                ? "border-lavender/50 text-lavender"
                : "border-hairline text-ash hover:text-fog"
            }`}
          >
            {level}
          </Link>
        ))}
      </nav>

      <form
        action="/app/findings"
        method="get"
        className="mb-5 flex flex-wrap items-end gap-2"
      >
        {severity ? <input type="hidden" name="severity" value={severity} /> : null}
        {status ? <input type="hidden" name="status" value={status} /> : null}
        <label className="block">
          <span className="mono-sm text-ash">Project</span>
          <select
            name="projectId"
            defaultValue={projectId ?? ""}
            className="mt-1 block h-9 min-w-[200px] border border-hairline bg-void px-2 font-mono text-[11.5px] text-fog"
          >
            <option value="">All projects</option>
            {projects.map((project) => (
              <option key={project.id} value={project.id}>
                {project.name}
              </option>
            ))}
          </select>
        </label>
        <button type="submit" className="btn btn-outline h-9 px-3">
          Filter
        </button>
        {projectId ? (
          <Link href={buildHref(severity ?? "")} className="mono-sm text-ash hover:text-fog">
            Clear project
          </Link>
        ) : null}
      </form>

      {error ? (
        <SetupNotice detail={error.message} />
      ) : findings.length === 0 ? (
        <EmptyState
          title="No findings match this view"
          body={
            severity || status
              ? "Relax the filter. An empty filtered list does not mean the application is clean."
              : "No scan has stored findings in this workspace yet. Run an assessment from a project to produce evidence."
          }
          action={
            <Link href="/app/projects" className="btn btn-outline h-9 px-3">
              Open projects
            </Link>
          }
        />
      ) : (
        <>
          <DataTable
            head={
              <>
                <Th>Finding</Th>
                <Th>Severity</Th>
                <Th>State</Th>
                <Th>Scanner</Th>
                <Th>Location</Th>
                <Th>AutoFix</Th>
                <Th />
              </>
            }
          >
            {findings.map((finding) => {
              const project = Array.isArray(finding.projects)
                ? finding.projects[0]
                : finding.projects;
              return (
                <tr key={finding.id} className="hover:bg-white/[0.02]">
                  <Td>
                    <Link
                      href={`/app/findings/${finding.id}`}
                      className="text-[13.5px] text-fog hover:text-lavender"
                    >
                      {finding.title}
                    </Link>
                    <span className="mt-0.5 block font-mono text-[10px] text-ash">
                      {project?.name ?? "Project"} · {finding.confidence} confidence
                    </span>
                  </Td>
                  <Td>
                    <span className="flex items-center gap-1.5 font-mono text-[10.5px] uppercase tracking-[0.12em]">
                      <SeverityDot severity={finding.severity} />
                      {finding.severity}
                    </span>
                  </Td>
                  <Td>
                    <Pill>{finding.status.replace(/_/g, " ")}</Pill>
                  </Td>
                  <Td>
                    <span className="font-mono text-[10.5px]">{finding.scanner}</span>
                  </Td>
                  <Td>
                    <span className="font-mono text-[10.5px]">
                      {finding.file_path
                        ? `${finding.file_path}${finding.line_start ? `:${finding.line_start}` : ""}`
                        : "—"}
                    </span>
                  </Td>
                  <Td>
                    <FixNowButton
                      findingId={finding.id}
                      compact
                      eligible={Boolean(finding.file_path)}
                      reason="This finding has no source location, so there is no code to patch. Review its evidence instead."
                    />
                  </Td>
                  <Td className="text-right">
                    <Link
                      href={`/app/findings/${finding.id}`}
                      className="mono-sm text-lavender hover:text-fog"
                    >
                      Open
                    </Link>
                  </Td>
                </tr>
              );
            })}
          </DataTable>
          <div className="mt-3 flex flex-wrap items-center justify-between gap-3 font-mono text-[10.5px] text-ash">
            <p>
              Showing {from + 1}–{from + findings.length} of {total} matching rows
              {OPEN_STATES.length ? " · open-state filter available above" : ""}
            </p>
            {page > 0 || hasNext ? (
              <div className="flex items-center gap-3">
                {page > 0 ? (
                  <Link href={pageHref(page - 1)} className="text-lavender hover:text-fog">
                    ← Previous
                  </Link>
                ) : null}
                {hasNext ? (
                  <Link href={pageHref(page + 1)} className="text-lavender hover:text-fog">
                    Next →
                  </Link>
                ) : null}
              </div>
            ) : null}
          </div>
        </>
      )}
    </div>
  );
}
