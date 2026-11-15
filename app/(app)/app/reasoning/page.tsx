import Link from "next/link";

import { EmptyState, PageHeader, Pill, SetupNotice } from "@/components/app/ui";
import { requireSession } from "@/lib/data/context";

export const metadata = { title: "AI security reasoning" };

type Row = {
  id: string;
  finding_id: string | null;
  project_id: string;
  kind: string;
  status: string;
  model: string | null;
  labels: string[] | null;
  created_at: string;
  findings: { title: string; severity: string } | { title: string; severity: string }[] | null;
  projects: { name: string } | { name: string }[] | null;
};

function one<T>(value: T | T[] | null): T | null {
  if (!value) return null;
  return Array.isArray(value) ? (value[0] ?? null) : value;
}

const STATUS_TONE: Record<string, "live" | "warn" | "danger" | "muted"> = {
  model: "live",
  ai_unavailable: "warn",
  insufficient_evidence: "warn",
};

export default async function ReasoningPage() {
  const { supabase, workspace } = await requireSession();
  if (!workspace) return null;

  const [{ data, error }, { data: findings }] = await Promise.all([
    supabase
      .from("ai_reasoning_sessions")
      .select(
        "id, finding_id, project_id, kind, status, model, labels, created_at, findings(title, severity), projects(name)",
      )
      .eq("workspace_id", workspace.id)
      .order("created_at", { ascending: false })
      .limit(50),
    supabase
      .from("findings")
      .select("id, project_id, title, severity")
      .eq("workspace_id", workspace.id)
      .in("status", ["open", "triaged", "under_review", "still_present"])
      .order("created_at", { ascending: false })
      .limit(50),
  ]);

  const rows = (data ?? []) as unknown as Row[];
  const findingRows = (findings ?? []) as unknown as Array<{
    id: string;
    project_id: string;
    title: string;
    severity: string;
  }>;
  const projectsWithFindings = Array.from(
    new Map(findingRows.map((row) => [row.project_id, row.project_id])).keys(),
  );

  return (
    <div className="max-w-4xl">
      <PageHeader
        eyebrow="AI security reasoning"
        title="Explanations tied to stored evidence"
        description="Each explanation is stored with the finding or project question it answers, the evidence it cites and the model that produced it. When OmniRoute is unavailable the stored summary is labelled instead of invented."
        actions={
          <>
            <Link href="/app/findings" className="btn btn-outline h-9 px-3">
              Open findings
            </Link>
            <Link href="/app/ai-intelligence" className="btn btn-outline h-9 px-3">
              Assessment AI sessions
            </Link>
          </>
        }
      />

      {error ? <SetupNotice detail={error.message} /> : null}

      {!error && rows.length === 0 ? (
        <EmptyState
          title="No explanation has been generated"
          body="Run AI analysis from a finding page or ask a project question from a project's AI overview. A session is stored here only after the backend returns an answer grounded in rows this workspace already holds."
          action={
            findingRows.length > 0 ? (
              <Link
                href={`/app/findings/${findingRows[0].id}`}
                className="btn btn-primary h-9 px-3"
              >
                Open a finding
              </Link>
            ) : (
              <Link href="/app/scans/new" className="btn btn-primary h-9 px-3">
                Start an assessment
              </Link>
            )
          }
        />
      ) : null}

      {rows.length > 0 ? (
        <ul className="panel divide-y divide-hairline">
          {rows.map((row) => {
            const finding = one(row.findings);
            const project = one(row.projects);
            const labels = row.labels ?? [];
            return (
              <li key={row.id} className="px-4 py-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="truncate text-[13.5px] text-fog">
                      {row.kind === "project"
                        ? `Project question · ${project?.name ?? "project"}`
                        : (finding?.title ?? "Finding explanation")}
                    </p>
                    <p className="mt-0.5 font-mono text-[10px] uppercase tracking-[0.14em] text-ash">
                      {new Date(row.created_at).toLocaleString()} ·{" "}
                      {row.model ?? "model not recorded"} · {row.kind}
                    </p>
                    {labels.length > 0 ? (
                      <div className="mt-1.5 flex flex-wrap gap-1.5">
                        {labels.map((label) => (
                          <Pill key={label} tone="muted">
                            {label.replace(/_/g, " ")}
                          </Pill>
                        ))}
                      </div>
                    ) : null}
                  </div>
                  <Pill tone={STATUS_TONE[row.status] ?? "muted"}>
                    {row.status.replace(/_/g, " ")}
                  </Pill>
                </div>
                <div className="mt-2 flex flex-wrap gap-3 font-mono text-[10.5px]">
                  {row.finding_id ? (
                    <Link
                      href={`/app/findings/${row.finding_id}`}
                      className="text-lavender hover:text-fog"
                    >
                      Open finding
                    </Link>
                  ) : null}
                  <Link
                    href={`/app/projects/${row.project_id}/ai`}
                    className="text-lavender hover:text-fog"
                  >
                    Project AI overview
                  </Link>
                </div>
              </li>
            );
          })}
        </ul>
      ) : null}

      {projectsWithFindings.length > 0 ? (
        <div className="mt-5 panel p-4">
          <h2 className="mono mb-2 text-ash">Ask across a project</h2>
          <p className="font-mono text-[11px] leading-relaxed text-ash">
            Project questions answer from stored counts, findings and evidence. Open a
            project&apos;s AI overview to ask one.
          </p>
          <div className="mt-2 flex flex-wrap gap-2">
            {projectsWithFindings.slice(0, 6).map((projectId) => (
              <Link
                key={projectId}
                href={`/app/projects/${projectId}/ai`}
                className="btn btn-outline h-8 px-2.5 text-[12px]"
              >
                {projectId.slice(0, 8)}
              </Link>
            ))}
          </div>
        </div>
      ) : null}
    </div>
  );
}
