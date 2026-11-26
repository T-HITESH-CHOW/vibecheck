import Link from "next/link";

import {
  EmptyState,
  InlineLink,
  PageHeader,
  Pill,
  SetupNotice,
  SeverityDot,
  StatCard,
} from "@/components/app/ui";
import { ScanAllowanceCard } from "@/components/app/ScanAllowanceCard";
import { requireSession } from "@/lib/data/context";
import { readScanQuota } from "@/lib/quota";

export const metadata = { title: "Overview" };

type ScanRow = {
  id: string;
  status: string;
  created_at: string;
  findings_total: number | null;
  projects: { name: string } | { name: string }[] | null;
};

type FindingRow = {
  id: string;
  severity: string;
  title: string;
  status: string;
  project_id: string;
  created_at: string;
};

export default async function DashboardPage() {
  const { supabase, workspace, role } = await requireSession();
  if (!workspace) return null;

  const ws = workspace.id;

  // Eight independent reads. They used to run in two waves, so the page waited
  // for the slowest count before it could even ask for the lists; one wave now.
  const [
    projectsRes,
    scansRes,
    runningRes,
    reportsRes,
    openRes,
    recentScansRes,
    topFindingsRes,
    severityRes,
  ] = await Promise.all([
      supabase
        .from("projects")
        .select("id", { count: "exact", head: true })
        .eq("workspace_id", ws),
      supabase
        .from("scans")
        .select("id", { count: "exact", head: true })
        .eq("workspace_id", ws),
      supabase
        .from("scans")
        .select("id", { count: "exact", head: true })
        .eq("workspace_id", ws)
        .in("status", ["queued", "running"]),
      supabase
        .from("reports")
        .select("id", { count: "exact", head: true })
        .eq("workspace_id", ws),
      supabase
        .from("findings")
        .select("id", { count: "exact", head: true })
        .eq("workspace_id", ws)
        .in("status", [
          "open",
          "triaged",
          "under_review",
          "ready_for_verification",
          "still_present",
        ]),
      supabase
        .from("scans")
        .select("id, status, created_at, findings_total, projects(name)")
        .eq("workspace_id", workspace.id)
        .order("created_at", { ascending: false })
        .limit(5),
      supabase
        .from("findings")
        .select("id, severity, title, status, project_id, created_at")
        .eq("workspace_id", workspace.id)
        .in("status", ["open", "triaged", "under_review", "still_present"])
        .order("created_at", { ascending: false })
        .limit(6),
      supabase
        .from("findings")
        .select("severity")
        .eq("workspace_id", workspace.id)
        .in("status", ["open", "triaged", "under_review", "still_present"]),
    ]);

  const projects = { total: projectsRes.count ?? 0 };
  const scans = { total: scansRes.count ?? 0 };
  const running = { total: runningRes.count ?? 0 };
  const reports = { total: reportsRes.count ?? 0 };
  const openFindings = { total: openRes.count ?? 0 };

  // Read-only: the counter is advanced only when a scan is accepted. If the
  // migration is missing this returns an explicit error, never a fake "3 of 3".
  const quota = await readScanQuota(supabase);

  const schemaMissing = Boolean(
    projectsRes.error ?? scansRes.error ?? reportsRes.error ?? openRes.error,
  );

  if (schemaMissing) {
    return (
      <div>
        <PageHeader
          eyebrow="Overview"
          title={workspace.name}
          description="Live workspace data. Nothing on this page is generated or estimated."
        />
        <SetupNotice detail={projectsRes.error?.message ?? scansRes.error?.message} />
      </div>
    );
  }

  const recentScans = recentScansRes.data;
  const topFindings = topFindingsRes.data;
  const severityRows = severityRes.data;

  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const row of (severityRows ?? []) as Array<{ severity: keyof typeof severityCounts }>) {
    if (row.severity in severityCounts) severityCounts[row.severity] += 1;
  }

  const scansRows = (recentScans ?? []) as unknown as ScanRow[];
  const findingRows = (topFindings ?? []) as unknown as FindingRow[];

  return (
    <div>
      <PageHeader
        eyebrow={`${workspace.kind} workspace · ${role ?? "member"}`}
        title={workspace.name}
        description="Everything below is read from your workspace with row-level security. Empty states mean nothing has been stored yet — not zero risk."
        actions={
          <>
            <Link href="/app/scans/new" className="btn btn-primary h-9 px-3">
              Start assessment
            </Link>
            <Link href="/app/projects/new" className="btn btn-outline h-9 px-3">
              New project
            </Link>
          </>
        }
      />

      <ScanAllowanceCard state={quota.state} error={quota.error} />

      <section className="mb-5 panel p-4">
        <p className="mono-sm mb-2 text-ash">Quick actions</p>
        <div className="flex flex-wrap gap-2">
          {[
            { href: "/app/workspaces", label: "New workspace" },
            { href: "/app/projects/new", label: "New project" },
            { href: "/app/scans/new", label: "Start assessment" },
            { href: "/app/scans/new", label: "Upload ZIP" },
            { href: "/app/github", label: "Connect GitHub" },
            { href: "/app/omniroute", label: "Initialize OmniRoute" },
            { href: "/app/findings", label: "View findings" },
            { href: "/app/autofix", label: "Open AutoFix" },
          ].map((action) => (
            <Link
              key={action.label}
              href={action.href}
              className="btn btn-outline h-8 px-2.5 text-[12px]"
            >
              {action.label}
            </Link>
          ))}
        </div>
      </section>

      <section className="mb-7 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <Link
          href="/app/workspaces"
          className="panel group flex flex-col gap-1 p-4 transition-colors hover:border-lavender/40"
        >
          <span className="mono-sm text-ash">Step 1</span>
          <span className="text-[13.5px] text-fog group-hover:text-lavender">
            Create or switch a workspace
          </span>
          <span className="font-mono text-[10px] text-ash">
            Workspaces hold projects, assessments and reports.
          </span>
        </Link>
        <Link
          href="/app/projects/new"
          className="panel group flex flex-col gap-1 p-4 transition-colors hover:border-lavender/40"
        >
          <span className="mono-sm text-ash">Step 2</span>
          <span className="text-[13.5px] text-fog group-hover:text-lavender">
            Create a project
          </span>
          <span className="font-mono text-[10px] text-ash">
            Name, type, optional website and repository URL.
          </span>
        </Link>
        <Link
          href="/app/scans/new"
          className="panel group flex flex-col gap-1 p-4 transition-colors hover:border-lavender/40"
        >
          <span className="mono-sm text-ash">Step 3</span>
          <span className="text-[13.5px] text-fog group-hover:text-lavender">
            Start an assessment
          </span>
          <span className="font-mono text-[10px] text-ash">
            Website URL, ZIP archive or GitHub repository.
          </span>
        </Link>
        <Link
          href="/app/github"
          className="panel group flex flex-col gap-1 p-4 transition-colors hover:border-lavender/40"
        >
          <span className="mono-sm text-ash">Connect</span>
          <span className="text-[13.5px] text-fog group-hover:text-lavender">
            GitHub repositories
          </span>
          <span className="font-mono text-[10px] text-ash">
            Install the App, then import a repository or push events.
          </span>
        </Link>
        <Link
          href="/app/omniroute"
          className="panel group flex flex-col gap-1 p-4 transition-colors hover:border-lavender/40"
        >
          <span className="mono-sm text-ash">Orchestrate</span>
          <span className="text-[13.5px] text-fog group-hover:text-lavender">
            Build and execute a plan
          </span>
          <span className="font-mono text-[10px] text-ash">
            OmniRoute tool registry, executions and receipts.
          </span>
        </Link>
        <Link
          href="/app/reports"
          className="panel group flex flex-col gap-1 p-4 transition-colors hover:border-lavender/40"
        >
          <span className="mono-sm text-ash">Deliver</span>
          <span className="text-[13.5px] text-fog group-hover:text-lavender">
            Generate a report
          </span>
          <span className="font-mono text-[10px] text-ash">
            Executive, client or technical output as PDF, HTML or JSON.
          </span>
        </Link>
      </section>

      <section className="mb-7 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard label="Projects" value={projects.total} />
        <StatCard label="Assessments" value={scans.total} hint={`${running.total} in flight`} />
        <StatCard
          label="Open findings"
          value={openFindings.total}
          hint={`${severityCounts.critical} critical · ${severityCounts.high} high`}
          tone={severityCounts.critical > 0 ? "warn" : "default"}
        />
        <StatCard label="Reports" value={reports.total} tone="accent" />
      </section>

      <div className="grid gap-5 lg:grid-cols-[1.4fr_1fr]">
        <section>
          <div className="mb-3 flex items-center justify-between">
            <h2 className="mono text-ash">Recent assessments</h2>
            <Link href="/app/scans" className="mono-sm text-lavender hover:text-fog">
              View all
            </Link>
          </div>
          {scansRows.length === 0 ? (
            <EmptyState
              title="No assessment has run yet"
              body="Upload a source archive or point an assessment at a website from inside a project. Results appear here only after a worker stores them."
              action={
                <Link href="/app/projects" className="btn btn-outline h-9 px-3">
                  Open projects
                </Link>
              }
            />
          ) : (
            <ul className="panel divide-y divide-hairline">
              {scansRows.map((scan) => {
                const project = Array.isArray(scan.projects)
                  ? scan.projects[0]
                  : scan.projects;
                return (
                  <li key={scan.id} className="flex items-center justify-between gap-3 px-4 py-3">
                    <div className="min-w-0">
                      <p className="truncate text-[13.5px] text-fog">
                        {project?.name ?? "Project"}
                      </p>
                      <p className="font-mono text-[10.5px] text-ash">
                        {new Date(scan.created_at).toLocaleString()} ·{" "}
                        {scan.findings_total ?? 0} findings
                      </p>
                    </div>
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
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        <section>
          <h2 className="mono mb-3 text-ash">Highest priority open findings</h2>
          {findingRows.length === 0 ? (
            <div className="panel p-5">
              <p className="font-mono text-[11.5px] leading-relaxed text-ash">
                No open findings stored. This is not a clean bill of health: run an
                assessment to produce evidence.
              </p>
            </div>
          ) : (
            <ul className="panel divide-y divide-hairline">
              {findingRows.map((finding) => (
                <li key={finding.id} className="px-4 py-3">
                  <Link
                    href={`/app/findings/${finding.id}`}
                    className="flex items-start gap-2 text-[13px] text-fog hover:text-lavender"
                  >
                    <span className="mt-1.5">
                      <SeverityDot severity={finding.severity} />
                    </span>
                    <span className="min-w-0">
                      <span className="block truncate">{finding.title}</span>
                      <span className="mt-0.5 block font-mono text-[10px] uppercase tracking-[0.14em] text-ash">
                        {finding.severity} · {finding.status}
                      </span>
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
          <p className="mt-3 font-mono text-[10.5px] text-ash">
            Severity is stored per finding. Confidence and verification state are
            shown on the finding page.
          </p>
        </section>
      </div>

      <p className="mt-8 font-mono text-[10.5px] text-ash">
        Need the raw counts?{" "}
        <InlineLink href="/app/scans">Assessment history</InlineLink> lists every
        run with its coverage.
      </p>
    </div>
  );
}
