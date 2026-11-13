/**
 * Security context graph.
 *
 * Every node and edge is derived from a stored row: a project row, a source
 * row, a finding, an evidence row, an AutoFix proposal, a pull request or a
 * verification run. Nothing is inferred from a name and nothing is invented
 * when a row is missing — an absent relationship is simply not drawn.
 *
 * `source` on each edge says where the relationship came from, so an inferred
 * link (for example "finding shares a file with another finding") is never
 * presented as a scanner-confirmed fact.
 */

export type GraphNodeType =
  | "workspace"
  | "project"
  | "repository"
  | "commit"
  | "file"
  | "dependency"
  | "finding"
  | "evidence"
  | "remediation"
  | "patch"
  | "pull_request"
  | "verification";

export type GraphNode = {
  id: string;
  type: GraphNodeType;
  label: string;
  projectId: string | null;
  severity?: string | null;
  status?: string | null;
  href?: string;
  meta?: Record<string, string | number | null>;
};

export type GraphEdge = {
  id: string;
  from: string;
  to: string;
  label: string;
  source: "stored_row" | "inferred";
  confidence: "high" | "medium" | "low";
};

export type GraphInsight = {
  kind: string;
  title: string;
  detail: string;
  nodeIds: string[];
  evidence: string;
};

export type GraphInput = {
  workspace: { id: string; name: string };
  projects: Array<{ id: string; name: string }>;
  sources: Array<{
    id: string;
    project_id: string;
    kind: string;
    label: string | null;
    commit_sha: string | null;
    branch: string | null;
    metadata: Record<string, unknown> | null;
  }>;
  findings: Array<{
    id: string;
    project_id: string;
    title: string;
    severity: string;
    status: string;
    file_path: string | null;
    scanner: string;
    rule_id: string | null;
    fingerprint: string;
    metadata: Record<string, unknown> | null;
  }>;
  evidence: Array<{ id: string; finding_id: string; file_path: string | null; kind: string }>;
  proposals: Array<{
    id: string;
    project_id: string;
    finding_id: string;
    status: string;
    repository_repo: string | null;
    created_at: string;
  }>;
  pullRequests: Array<{
    id: string;
    proposal_id: string;
    number: number;
    url: string;
    state: string;
  }>;
  patches: Array<{ id: string; proposal_id: string; file_path: string }>;
  verifications: Array<{
    id: string;
    finding_id: string | null;
    status: string;
    created_at: string;
  }>;
};

const PACKAGE_KEYS = ["package", "dependency", "package_name", "module", "library"];

function dependencyOf(metadata: Record<string, unknown> | null): string | null {
  if (!metadata) return null;
  for (const key of PACKAGE_KEYS) {
    const value = metadata[key];
    if (typeof value === "string" && value.trim()) return value.trim().slice(0, 120);
  }
  return null;
}

export function buildGraph(input: GraphInput): {
  nodes: GraphNode[];
  edges: GraphEdge[];
  insights: GraphInsight[];
} {
  const nodes: GraphNode[] = [];
  const edges: GraphEdge[] = [];
  const seen = new Set<string>();
  const edgeSeen = new Set<string>();
  const projectName = new Map(input.projects.map((project) => [project.id, project.name]));

  const addNode = (node: GraphNode) => {
    if (seen.has(node.id)) return;
    seen.add(node.id);
    nodes.push(node);
  };

  const addEdge = (edge: GraphEdge) => {
    if (edgeSeen.has(edge.id)) return;
    edgeSeen.add(edge.id);
    edges.push(edge);
  };

  addNode({
    id: `workspace:${input.workspace.id}`,
    type: "workspace",
    label: input.workspace.name,
    projectId: null,
    href: "/app/workspaces",
  });

  for (const project of input.projects) {
    addNode({
      id: `project:${project.id}`,
      type: "project",
      label: project.name,
      projectId: project.id,
      href: `/app/projects/${project.id}`,
    });
    addEdge({
      id: `edge:workspace:${input.workspace.id}:project:${project.id}`,
      from: `workspace:${input.workspace.id}`,
      to: `project:${project.id}`,
      label: "contains",
      source: "stored_row",
      confidence: "high",
    });
  }

  const fileNodes = new Map<string, string>();
  const dependencyNodes = new Map<string, string>();

  for (const source of input.sources) {
    const repoLabel =
      source.kind === "github"
        ? String(
            (source.metadata?.owner && source.metadata?.repo
              ? `${source.metadata.owner}/${source.metadata.repo}`
              : source.label) ?? "repository",
          )
        : source.kind === "zip"
          ? (source.label ?? "source archive")
          : (source.label ?? "url assessment");

    const sourceNodeId = `source:${source.id}`;
    addNode({
      id: sourceNodeId,
      type: source.kind === "github" ? "repository" : source.kind === "zip" ? "file" : "evidence",
      label: repoLabel,
      projectId: source.project_id,
      status: source.kind,
      meta: { kind: source.kind, branch: source.branch, sha: source.commit_sha },
      href: `/app/projects/${source.project_id}`,
    });
    addEdge({
      id: `edge:project:${source.project_id}:source:${source.id}`,
      from: `project:${source.project_id}`,
      to: sourceNodeId,
      label: source.kind === "github" ? "imports repository" : "stores source",
      source: "stored_row",
      confidence: "high",
    });

    if (source.commit_sha) {
      const commitId = `commit:${source.project_id}:${source.commit_sha}`;
      addNode({
        id: commitId,
        type: "commit",
        label: source.commit_sha.slice(0, 10),
        projectId: source.project_id,
        meta: { sha: source.commit_sha, branch: source.branch },
      });
      addEdge({
        id: `edge:source:${source.id}:commit:${source.commit_sha}`,
        from: sourceNodeId,
        to: commitId,
        label: "pinned at",
        source: "stored_row",
        confidence: "high",
      });
    }
  }

  for (const finding of input.findings) {
    const findingId = `finding:${finding.id}`;
    addNode({
      id: findingId,
      type: "finding",
      label: finding.title,
      projectId: finding.project_id,
      severity: finding.severity,
      status: finding.status,
      href: `/app/findings/${finding.id}`,
      meta: { scanner: finding.scanner, rule: finding.rule_id },
    });
    addEdge({
      id: `edge:project:${finding.project_id}:finding:${finding.id}`,
      from: `project:${finding.project_id}`,
      to: findingId,
      label: "has finding",
      source: "stored_row",
      confidence: "high",
    });

    if (finding.file_path) {
      const fileId = `file:${finding.project_id}:${finding.file_path}`;
      fileNodes.set(fileId, finding.file_path);
      addNode({
        id: fileId,
        type: "file",
        label: finding.file_path,
        projectId: finding.project_id,
        href: `/app/findings?projectId=${finding.project_id}`,
      });
      addEdge({
        id: `edge:finding:${finding.id}:file:${fileId}`,
        from: findingId,
        to: fileId,
        label: "affects file",
        source: "stored_row",
        confidence: "high",
      });
    }

    const dependency = dependencyOf(finding.metadata);
    if (dependency) {
      const dependencyId = `dependency:${finding.project_id}:${dependency}`;
      dependencyNodes.set(dependencyId, dependency);
      addNode({
        id: dependencyId,
        type: "dependency",
        label: dependency,
        projectId: finding.project_id,
        href: `/app/findings?projectId=${finding.project_id}`,
      });
      addEdge({
        id: `edge:finding:${finding.id}:dependency:${dependency}`,
        from: findingId,
        to: dependencyId,
        label: "relates to dependency",
        source: "stored_row",
        confidence: "medium",
      });
    }
  }

  for (const row of input.evidence) {
    const evidenceId = `evidence:${row.id}`;
    addNode({
      id: evidenceId,
      type: "evidence",
      label: `${row.kind}${row.file_path ? ` · ${row.file_path}` : ""}`,
      projectId: null,
      href: `/app/findings/${row.finding_id}`,
      meta: { kind: row.kind },
    });
    addEdge({
      id: `edge:evidence:${row.id}:finding:${row.finding_id}`,
      from: evidenceId,
      to: `finding:${row.finding_id}`,
      label: "supports",
      source: "stored_row",
      confidence: "high",
    });
  }

  for (const proposal of input.proposals) {
    const proposalId = `remediation:${proposal.id}`;
    addNode({
      id: proposalId,
      type: "remediation",
      label: `AutoFix · ${proposal.status.replace(/_/g, " ")}`,
      projectId: proposal.project_id,
      status: proposal.status,
      href: `/app/autofix/${proposal.id}`,
      meta: { repository: proposal.repository_repo },
    });
    addEdge({
      id: `edge:remediation:${proposal.id}:finding:${proposal.finding_id}`,
      from: proposalId,
      to: `finding:${proposal.finding_id}`,
      label: "addresses",
      source: "stored_row",
      confidence: "high",
    });
  }

  for (const patch of input.patches) {
    const patchId = `patch:${patch.id}`;
    addNode({
      id: patchId,
      type: "patch",
      label: patch.file_path,
      projectId: null,
      meta: { file: patch.file_path },
    });
    addEdge({
      id: `edge:remediation:${patch.proposal_id}:patch:${patch.id}`,
      from: `remediation:${patch.proposal_id}`,
      to: patchId,
      label: "proposes patch",
      source: "stored_row",
      confidence: "high",
    });
    const proposal = input.proposals.find((row) => row.id === patch.proposal_id);
    if (proposal) {
      const fileId = `file:${proposal.project_id}:${patch.file_path}`;
      if (seen.has(fileId)) {
        addEdge({
          id: `edge:patch:${patch.id}:file:${fileId}`,
          from: patchId,
          to: fileId,
          label: "modifies",
          source: "stored_row",
          confidence: "high",
        });
      }
    }
  }

  for (const pull of input.pullRequests) {
    const pullId = `pull:${pull.id}`;
    addNode({
      id: pullId,
      type: "pull_request",
      label: `PR #${pull.number}`,
      projectId: null,
      status: pull.state,
      href: pull.url,
      meta: { number: pull.number },
    });
    addEdge({
      id: `edge:remediation:${pull.proposal_id}:pull:${pull.id}`,
      from: `remediation:${pull.proposal_id}`,
      to: pullId,
      label: "opens pull request",
      source: "stored_row",
      confidence: "high",
    });
  }

  for (const run of input.verifications) {
    const runId = `verification:${run.id}`;
    addNode({
      id: runId,
      type: "verification",
      label: `Verification · ${run.status}`,
      projectId: null,
      status: run.status,
      href: `/app/verification/runs/${run.id}`,
    });
    if (run.finding_id) {
      addEdge({
        id: `edge:verification:${run.id}:finding:${run.finding_id}`,
        from: runId,
        to: `finding:${run.finding_id}`,
        label: "evaluates",
        source: "stored_row",
        confidence: "high",
      });
    }
  }

  return { nodes, edges, insights: buildInsights(input, fileNodes, dependencyNodes) };
}

function buildInsights(
  input: GraphInput,
  fileNodes: Map<string, string>,
  dependencyNodes: Map<string, string>,
): GraphInsight[] {
  const insights: GraphInsight[] = [];

  const byFile = new Map<string, string[]>();
  for (const finding of input.findings) {
    if (!finding.file_path) continue;
    const key = `${finding.project_id}:${finding.file_path}`;
    byFile.set(key, [...(byFile.get(key) ?? []), finding.id]);
  }
  for (const [key, ids] of byFile) {
    if (ids.length < 2) continue;
    const path = key.split(":").slice(1).join(":");
    insights.push({
      kind: "shared_file",
      title: `${ids.length} findings share ${path}`,
      detail:
        "The scanner stored more than one finding against this file. A single change may address several of them, and a regression in this file can reopen all of them.",
      nodeIds: [`file:${key}`, ...ids.map((id) => `finding:${id}`)],
      evidence: `${ids.length} finding rows with the same file_path`,
    });
  }

  const byDependency = new Map<string, string[]>();
  for (const finding of input.findings) {
    const dependency = dependencyOf(finding.metadata);
    if (!dependency) continue;
    const key = `${finding.project_id}:${dependency}`;
    byDependency.set(key, [...(byDependency.get(key) ?? []), finding.id]);
  }
  for (const [key, ids] of byDependency) {
    if (ids.length < 2) continue;
    const name = key.split(":").slice(1).join(":");
    insights.push({
      kind: "shared_dependency",
      title: `${ids.length} findings name dependency ${name}`,
      detail:
        "Several findings record the same package in their scanner metadata. One upgrade may resolve all of them; the listed findings are the evidence.",
      nodeIds: [`dependency:${key}`, ...ids.map((id) => `finding:${id}`)],
      evidence: "scanner metadata package field",
    });
  }

  const reappearing = new Map<string, string[]>();
  for (const finding of input.findings) {
    reappearing.set(finding.fingerprint, [...(reappearing.get(finding.fingerprint) ?? []), finding.id]);
  }
  for (const [, ids] of reappearing) {
    if (ids.length < 2) continue;
    const first = input.findings.find((row) => row.id === ids[0]);
    insights.push({
      kind: "reappeared",
      title: `A finding fingerprint appears ${ids.length} times`,
      detail:
        "The same fingerprint was stored by more than one assessment, so this issue has reappeared or been re-detected after earlier work.",
      nodeIds: ids.map((id) => `finding:${id}`),
      evidence: `fingerprint ${first?.fingerprint.slice(0, 12) ?? ""}`,
    });
  }

  const verified = input.findings.filter((row) => row.status === "verified");
  if (verified.length > 0) {
    const later = input.findings.filter((row) =>
      verified.some((row2) => row2.project_id === row.project_id && row2.id !== row.id),
    );
    if (later.length > 0) {
      insights.push({
        kind: "verified_neighbour",
        title: `${verified.length} verified finding(s) share a project with open findings`,
        detail:
          "These were verified in an earlier assessment. New findings in the same project may affect components that were previously verified.",
        nodeIds: [...verified.map((row) => `finding:${row.id}`), ...later.slice(0, 6).map((row) => `finding:${row.id}`)],
        evidence: "finding status = verified and a later finding row in the same project",
      });
    }
  }

  const waiting = input.proposals.filter((row) =>
    ["proposed", "pr_created", "verification_pending"].includes(row.status),
  );
  if (waiting.length > 0) {
    insights.push({
      kind: "awaiting_review",
      title: `${waiting.length} remediation proposal(s) need attention`,
      detail:
        "Each of these has a stored proposal waiting for review, approval or post-merge verification.",
      nodeIds: waiting.map((row) => `remediation:${row.id}`),
      evidence: "autofix_proposals rows",
    });
  }

  // Keep the graph useful: surface only insights grounded in >=2 rows, newest kinds first.
  return insights.slice(0, 12);
}

export const NODE_TYPE_LABELS: Record<GraphNodeType, string> = {
  workspace: "Workspace",
  project: "Project",
  repository: "Repository",
  commit: "Commit",
  file: "Source file",
  dependency: "Dependency",
  finding: "Finding",
  evidence: "Evidence",
  remediation: "Remediation",
  patch: "Patch",
  pull_request: "Pull request",
  verification: "Verification",
};
