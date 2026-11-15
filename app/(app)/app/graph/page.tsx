import Link from "next/link";

import { SecurityGraph } from "@/components/app/SecurityGraph";
import { EmptyState, PageHeader, SetupNotice } from "@/components/app/ui";
import { requireSession } from "@/lib/data/context";
import { buildGraph } from "@/lib/graph";

export const metadata = { title: "Security graph" };

export default async function SecurityGraphPage({
  searchParams,
}: {
  searchParams: Promise<{ projectId?: string }>;
}) {
  const { projectId } = await searchParams;
  const { supabase, workspace } = await requireSession();
  if (!workspace) return null;

  const [projectRes, sourceRes, findingRes, evidenceRes, proposalRes, patchRes, pullRes, verificationRes] =
    await Promise.all([
      supabase.from("projects").select("id, name").eq("workspace_id", workspace.id).order("name"),
      supabase
        .from("project_sources")
        .select("id, project_id, kind, label, commit_sha, branch, metadata, created_at")
        .eq("workspace_id", workspace.id)
        .order("created_at", { ascending: false })
        .limit(200),
      supabase
        .from("findings")
        .select("id, project_id, title, severity, status, file_path, scanner, rule_id, fingerprint, metadata")
        .eq("workspace_id", workspace.id)
        .order("created_at", { ascending: false })
        .limit(300),
      supabase
        .from("finding_evidence")
        .select("id, finding_id, file_path, kind")
        .eq("workspace_id", workspace.id)
        .limit(500),
      supabase
        .from("autofix_proposals")
        .select("id, project_id, finding_id, status, repository_repo, created_at")
        .eq("workspace_id", workspace.id)
        .limit(100),
      supabase
        .from("autofix_patches")
        .select("id, proposal_id, file_path")
        .limit(200),
      supabase
        .from("autofix_pull_requests")
        .select("id, proposal_id, number, url, state")
        .eq("workspace_id", workspace.id)
        .limit(100),
      supabase
        .from("contract_verification_runs")
        .select("id, finding_id, status, created_at")
        .eq("workspace_id", workspace.id)
        .order("created_at", { ascending: false })
        .limit(50),
    ]);

  if (projectRes.error) return <SetupNotice detail={projectRes.error.message} />;

  const projects = (projectRes.data ?? []) as Array<{ id: string; name: string }>;
  const graph = buildGraph({
    workspace: { id: workspace.id, name: workspace.name },
    projects,
    sources: (sourceRes.data ?? []) as never,
    findings: (findingRes.data ?? []) as never,
    evidence: (evidenceRes.data ?? []) as never,
    proposals: (proposalRes.data ?? []) as never,
    pullRequests: (pullRes.data ?? []) as never,
    patches: (patchRes.data ?? []) as never,
    verifications: (verificationRes.data ?? []) as never,
  });

  return (
    <div>
      <PageHeader
        eyebrow="Security context graph"
        title="How findings connect"
        description="Projects, repositories, pinned commits, files, dependencies, findings, evidence, AutoFix proposals, patches, pull requests and verification runs — drawn only from stored rows."
        actions={
          <>
            <Link href="/app/autofix" className="btn btn-outline h-9 px-3">
              AutoFix
            </Link>
            <Link href="/app/findings" className="btn btn-outline h-9 px-3">
              Findings
            </Link>
          </>
        }
      />

      {graph.nodes.length <= 1 ? (
        <EmptyState
          title="Nothing to map yet"
          body="The graph draws stored projects, sources, findings, evidence and remediation. Import a repository or upload a source and run an assessment to produce real nodes."
          action={
            <Link href="/app/projects" className="btn btn-outline h-9 px-3">
              Open projects
            </Link>
          }
        />
      ) : (
        <>
          {projectId ? (
            <p className="mb-3 font-mono text-[10.5px] text-ash">
              Filtered to project{" "}
              {projects.find((project) => project.id === projectId)?.name ?? projectId}. The filter
              is applied inside the graph, not by guessing.
            </p>
          ) : null}
          <SecurityGraph
            nodes={graph.nodes}
            edges={graph.edges}
            insights={graph.insights}
            projects={projects}
            initialProjectId={projectId ?? ""}
          />
        </>
      )}
    </div>
  );
}
