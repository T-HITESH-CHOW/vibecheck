import Link from "next/link";

import { EmptyState, PageHeader, Pill, SetupNotice } from "@/components/app/ui";
import { requireSession } from "@/lib/data/context";

export const metadata = { title: "AutoFix" };

type Proposal = {
  id: string;
  project_id: string;
  finding_id: string;
  status: string;
  summary: string | null;
  confidence: string | null;
  repository_owner: string | null;
  repository_repo: string | null;
  base_branch: string | null;
  base_commit_sha: string | null;
  blocked_reason: string | null;
  rejected_reason: string | null;
  created_at: string;
  updated_at: string;
  approved_at: string | null;
};

const STATUS_TONE: Record<string, "live" | "warn" | "danger" | "muted"> = {
  verified_resolved: "live",
  pr_created: "warn",
  merged: "warn",
  verification_pending: "warn",
  proposed: "warn",
  blocked: "danger",
  validation_failed: "danger",
  regression_detected: "danger",
  still_present: "danger",
  rejected: "muted",
  failed: "danger",
};

export default async function AutofixPage({
  searchParams,
}: {
  searchParams: Promise<{ status?: string; projectId?: string; severity?: string; repository?: string }>;
}) {
  const { status, projectId, severity, repository } = await searchParams;
  const { supabase, workspace } = await requireSession();
  if (!workspace) return null;

  let query = supabase
    .from("autofix_proposals")
    .select(
      "id, project_id, finding_id, status, summary, confidence, repository_owner, repository_repo, base_branch, base_commit_sha, blocked_reason, rejected_reason, created_at, updated_at, approved_at",
    )
    .eq("workspace_id", workspace.id)
    .order("created_at", { ascending: false })
    .limit(200);

  if (status) query = query.eq("status", status);
  if (projectId) query = query.eq("project_id", projectId);
  if (repository) query = query.eq("repository_repo", repository);

  const { data, error } = await query;
  let proposals = (data ?? []) as unknown as Proposal[];

  const findingIds = [...new Set(proposals.map((row) => row.finding_id))];
  const [{ data: findingData }, { data: projectData }, { data: pullData }] = await Promise.all([
    findingIds.length
      ? supabase
          .from("findings")
          .select("id, title, severity, status, file_path")
          .in("id", findingIds.slice(0, 200))
      : Promise.resolve({ data: [] }),
    supabase.from("projects").select("id, name").eq("workspace_id", workspace.id).order("name"),
    supabase
      .from("autofix_pull_requests")
      .select("id, proposal_id, number, url, state, merged_at, created_at")
      .eq("workspace_id", workspace.id)
      .limit(200),
  ]);

  const findings = new Map(
    ((findingData ?? []) as Array<{ id: string; title: string; severity: string; status: string; file_path: string | null }>).map(
      (row) => [row.id, row],
    ),
  );
  const projects = (projectData ?? []) as Array<{ id: string; name: string }>;
  const pulls = (pullData ?? []) as Array<{
    id: string;
    proposal_id: string;
    number: number;
    url: string;
    state: string;
    merged_at: string | null;
    created_at: string;
  }>;

  if (severity) {
    proposals = proposals.filter((row) => findings.get(row.finding_id)?.severity === severity);
  }

  const counts = proposals.reduce<Record<string, number>>((acc, row) => {
    acc[row.status] = (acc[row.status] ?? 0) + 1;
    return acc;
  }, {});

  const pullByProposal = new Map(pulls.map((row) => [row.proposal_id, row]));

  const timeline = [
    ...proposals.map((row) => ({
      at: row.created_at,
      label: "Proposal created",
      detail: findings.get(row.finding_id)?.title ?? row.finding_id.slice(0, 8),
      href: `/app/autofix/${row.id}`,
    })),
    ...proposals
      .filter((row) => row.approved_at)
      .map((row) => ({
        at: row.approved_at as string,
        label: "Approved",
        detail: `${row.repository_owner ?? ""}/${row.repository_repo ?? ""}`,
        href: `/app/autofix/${row.id}`,
      })),
    ...pulls.map((row) => ({
      at: row.created_at,
      label: `Pull request #${row.number} ${row.state}`,
      detail: row.url,
      href: `/app/autofix/${row.proposal_id}`,
    })),
    ...pulls
      .filter((row) => row.merged_at)
      .map((row) => ({
        at: row.merged_at as string,
        label: "Merged",
        detail: `PR #${row.number}`,
        href: `/app/autofix/${row.proposal_id}`,
      })),
    ...proposals
      .filter((row) => ["verification_pending", "verified_resolved", "still_present", "regression_detected"].includes(row.status))
      .map((row) => ({
        at: row.updated_at,
        label: `Verification · ${row.status.replace(/_/g, " ")}`,
        detail: findings.get(row.finding_id)?.title ?? "",
        href: `/app/autofix/${row.id}`,
      })),
  ]
    .sort((a, b) => (a.at < b.at ? 1 : -1))
    .slice(0, 12);

  const buildHref = (patch: Record<string, string | undefined>) => {
    const params = new URLSearchParams();
    const merged = { status, projectId, severity, repository, ...patch };
    for (const [key, value] of Object.entries(merged)) {
      if (value) params.set(key, value);
    }
    const qs = params.toString();
    return `/app/autofix${qs ? `?${qs}` : ""}`;
  };

  return (
    <div>
      <PageHeader
        eyebrow="AutoFix"
        title="Proposed fixes"
        description="Every proposal is generated from a pinned revision, validated against the original file, and only becomes a branch and pull request after an explicit approval. VibeCheck never merges."
        actions={
          <Link href="/app/findings" className="btn btn-outline h-9 px-3">
            Open findings
          </Link>
        }
      />

      <div className="mb-5 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
        {[
          { label: "Awaiting review", value: (counts.proposed ?? 0) + (counts.validation_failed ?? 0) },
          { label: "Open pull requests", value: pulls.filter((row) => row.state === "open").length },
          { label: "Merged", value: pulls.filter((row) => row.state === "merged" || row.merged_at).length },
          { label: "Verified resolved", value: counts.verified_resolved ?? 0 },
        ].map((card) => (
          <div key={card.label} className="panel p-3">
            <p className="font-mono text-[9.5px] uppercase tracking-[0.14em] text-ash">{card.label}</p>
            <p className="mt-1 font-display text-[22px] text-fog">{card.value}</p>
          </div>
        ))}
      </div>

      <div className="mb-4 flex flex-wrap gap-2">
        {[
          { key: "", label: "All" },
          { key: "proposed", label: "Proposed" },
          { key: "pr_created", label: "PR open" },
          { key: "verification_pending", label: "Verifying" },
          { key: "verified_resolved", label: "Verified" },
          { key: "validation_failed", label: "Failed validation" },
          { key: "regression_detected", label: "Regression" },
        ].map((item) => (
          <Link
            key={item.key || "all"}
            href={buildHref({ status: item.key })}
            className={`mono-sm border px-2.5 py-1.5 ${
              (status ?? "") === item.key
                ? "border-lavender/50 text-lavender"
                : "border-hairline text-ash hover:text-fog"
            }`}
          >
            {item.label}
          </Link>
        ))}
      </div>

      <form action="/app/autofix" method="get" className="mb-5 flex flex-wrap items-end gap-2">
        {status ? <input type="hidden" name="status" value={status} /> : null}
        <label className="block">
          <span className="mono-sm text-ash">Project</span>
          <select
            name="projectId"
            defaultValue={projectId ?? ""}
            className="mt-1 block h-9 min-w-[180px] border border-hairline bg-void px-2 font-mono text-[11.5px] text-fog"
          >
            <option value="">All projects</option>
            {projects.map((project) => (
              <option key={project.id} value={project.id}>
                {project.name}
              </option>
            ))}
          </select>
        </label>
        <label className="block">
          <span className="mono-sm text-ash">Severity</span>
          <select
            name="severity"
            defaultValue={severity ?? ""}
            className="mt-1 block h-9 border border-hairline bg-void px-2 font-mono text-[11.5px] text-fog"
          >
            <option value="">Any</option>
            {["critical", "high", "medium", "low", "info"].map((level) => (
              <option key={level} value={level}>
                {level}
              </option>
            ))}
          </select>
        </label>
        <label className="block">
          <span className="mono-sm text-ash">Repository</span>
          <input
            name="repository"
            defaultValue={repository ?? ""}
            placeholder="widgets"
            className="mt-1 block h-9 w-[150px] border border-hairline bg-void px-2 font-mono text-[11.5px] text-fog"
          />
        </label>
        <button type="submit" className="btn btn-outline h-9 px-3">
          Filter
        </button>
        <Link href="/app/autofix" className="mono-sm text-ash hover:text-fog">
          Reset
        </Link>
      </form>

      {error ? (
        <SetupNotice detail={error.message} />
      ) : proposals.length === 0 ? (
        <EmptyState
          title="No AutoFix proposal matches this view"
          body="Open a finding with a stored source location and evidence, then use Fix Now. A proposal without a pinned source cannot be generated, so an empty list here is honest rather than a bug."
          action={
            <Link href="/app/findings" className="btn btn-outline h-9 px-3">
              Open findings
            </Link>
          }
        />
      ) : (
        <div className="grid gap-5 lg:grid-cols-[1.5fr_1fr]">
          <ul className="panel divide-y divide-hairline">
            {proposals.map((row) => {
              const finding = findings.get(row.finding_id);
              const pull = pullByProposal.get(row.id);
              return (
                <li key={row.id} className="px-4 py-3">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <Link href={`/app/autofix/${row.id}`} className="text-[13.5px] text-fog hover:text-lavender">
                      {finding?.title ?? row.finding_id.slice(0, 8)}
                    </Link>
                    <Pill tone={STATUS_TONE[row.status] ?? "muted"}>{row.status.replace(/_/g, " ")}</Pill>
                  </div>
                  <p className="mt-1 font-mono text-[10.5px] text-ash">
                    {finding?.severity ?? "unknown severity"} ·{" "}
                    {row.repository_owner ? `${row.repository_owner}/${row.repository_repo}` : "no repository"} ·{" "}
                    {row.base_commit_sha ? row.base_commit_sha.slice(0, 10) : "unpinned"}
                    {pull ? ` · PR #${pull.number} (${pull.state})` : ""}
                  </p>
                  {row.blocked_reason ? (
                    <p className="mt-1 max-w-xl font-mono text-[10px] leading-relaxed text-red-300">
                      {row.blocked_reason}
                    </p>
                  ) : row.summary ? (
                    <p className="mt-1 max-w-xl font-mono text-[10px] leading-relaxed text-muted">
                      {row.summary.slice(0, 200)}
                    </p>
                  ) : null}
                  <div className="mt-2 flex gap-3">
                    <Link href={`/app/autofix/${row.id}`} className="mono-sm text-lavender hover:text-fog">
                      Review
                    </Link>
                    <Link href={`/app/findings/${row.finding_id}`} className="mono-sm text-ash hover:text-fog">
                      Finding
                    </Link>
                    {pull ? (
                      <a
                        href={pull.url}
                        target="_blank"
                        rel="noreferrer"
                        className="mono-sm text-ash hover:text-fog"
                      >
                        PR #{pull.number} ↗
                      </a>
                    ) : null}
                  </div>
                </li>
              );
            })}
          </ul>

          <section className="panel h-fit p-4">
            <h2 className="mono mb-3 text-ash">Activity timeline</h2>
            {timeline.length === 0 ? (
              <p className="font-mono text-[11px] text-ash">No AutoFix activity is recorded yet.</p>
            ) : (
              <ol className="space-y-3">
                {timeline.map((item, index) => (
                  <li key={`${item.at}-${index}`} className="border-l border-violet/30 pl-3">
                    <p className="mono-sm text-lavender">{item.label}</p>
                    <p className="font-mono text-[10px] text-muted">{item.detail.slice(0, 90)}</p>
                    <p className="font-mono text-[9px] text-ash">
                      {new Date(item.at).toLocaleString()}
                    </p>
                  </li>
                ))}
              </ol>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
