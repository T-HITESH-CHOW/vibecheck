import Link from "next/link";

import { ReceiptDownload } from "@/components/evidence/ReceiptDownload";
import { TenantIsolationRunner } from "@/components/verification/TenantIsolationRunner";
import { EmptyState, PageHeader, Pill, SetupNotice } from "@/components/app/ui";
import { can, requireSession } from "@/lib/data/context";

export const metadata = { title: "Verification" };

type FindingRun = {
  id: string;
  finding_id: string;
  status: string;
  created_at: string;
};

type ContractRun = {
  id: string;
  project_id: string;
  kind: string;
  status: string;
  fixture_version: string | null;
  summary: { total?: number; passed?: number; failed?: number; headline?: string } | null;
  created_at: string;
  contract_version_id: string | null;
  projects: { name: string } | { name: string }[] | null;
};

export default async function VerificationPage() {
  const { supabase, workspace, role } = await requireSession();
  if (!workspace) return null;

  const [runsRes, contractRunsRes, projectsRes, versionsRes, contractsRes] =
    await Promise.all([
      supabase
        .from("verification_runs")
        .select("id, finding_id, status, created_at")
        .eq("workspace_id", workspace.id)
        .order("created_at", { ascending: false })
        .limit(50),
      supabase
        .from("contract_verification_runs")
        .select(
          "id, project_id, kind, status, fixture_version, summary, created_at, contract_version_id, projects(name)",
        )
        .eq("workspace_id", workspace.id)
        .order("created_at", { ascending: false })
        .limit(20),
      supabase
        .from("projects")
        .select("id, name")
        .eq("workspace_id", workspace.id)
        .order("name", { ascending: true }),
      supabase
        .from("security_contract_versions")
        .select("id, version, contract_id, status")
        .eq("workspace_id", workspace.id)
        .eq("status", "approved")
        .order("approved_at", { ascending: false })
        .limit(20),
      supabase
        .from("security_contracts")
        .select("id, name")
        .eq("workspace_id", workspace.id),
    ]);

  if (runsRes.error || contractRunsRes.error) {
    return (
      <div>
        <PageHeader
          eyebrow="Verification"
          title="Independent re-tests"
          description="Verification is recorded from execution, never from a status dropdown."
        />
        <SetupNotice detail={runsRes.error?.message ?? contractRunsRes.error?.message} />
      </div>
    );
  }

  const runs = (runsRes.data ?? []) as unknown as FindingRun[];
  const contractRuns = (contractRunsRes.data ?? []) as unknown as ContractRun[];
  const projects = (projectsRes.data ?? []) as unknown as Array<{ id: string; name: string }>;
  const contractNames = new Map(
    ((contractsRes.data ?? []) as unknown as Array<{ id: string; name: string }>).map((row) => [
      row.id,
      row.name,
    ]),
  );
  const versions = ((versionsRes.data ?? []) as unknown as Array<{
    id: string;
    version: number;
    contract_id: string;
  }>).map((row) => ({
    id: row.id,
    label: `${contractNames.get(row.contract_id) ?? "Contract"} · v${row.version}`,
  }));

  return (
    <div>
      <PageHeader
        eyebrow="Verification"
        title="Evidence, not a status dropdown"
        description="Contract verification records the fixture version, the contract version and each scenario outcome. A finding moves to verified only when a re-test produced evidence."
        actions={
          <Link href="/app/contracts" className="btn btn-outline h-9 px-3">
            Security contracts
          </Link>
        }
      />

      {can(role, "developer") ? (
        <div className="mb-6">
          <TenantIsolationRunner
            workspaceId={workspace.id}
            projects={projects}
            versions={versions}
          />
        </div>
      ) : null}

      <section className="mb-8">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="mono text-ash">Contract verification runs</h2>
          <span className="mono-sm text-ash">{contractRuns.length} stored</span>
        </div>
        {contractRuns.length === 0 ? (
          <EmptyState
            title="No contract verification has run"
            body="Run the tenant isolation proof against a project. Results, decisions and a receipt are stored only when the fixture actually executed."
          />
        ) : (
          <ul className="panel divide-y divide-hairline">
            {contractRuns.map((run) => {
              const project = Array.isArray(run.projects) ? run.projects[0] : run.projects;
              return (
                <li key={run.id} className="px-4 py-3">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <Link
                        href={`/app/verification/runs/${run.id}`}
                        className="text-[13px] text-fog hover:text-lavender"
                      >
                        {project?.name ?? "Project"} · {run.kind.replace(/_/g, " ")}
                      </Link>
                      <p className="mt-0.5 font-mono text-[10px] text-ash">
                        {new Date(run.created_at).toLocaleString()} · fixture{" "}
                        {run.fixture_version ?? "not recorded"} ·{" "}
                        {run.summary?.passed ?? 0}/{run.summary?.total ?? 0} scenarios passed
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Pill tone={run.status === "completed" ? "live" : "warn"}>
                        {run.status}
                      </Pill>
                      <ReceiptDownload runId={run.id} />
                    </div>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      <section>
        <div className="mb-3 flex items-center justify-between">
          <h2 className="mono text-ash">Finding re-tests</h2>
          <Link href="/app/findings" className="mono-sm text-lavender hover:text-fog">
            Open findings
          </Link>
        </div>
        {runs.length === 0 ? (
          <EmptyState
            title="No finding verification has been requested"
            body="Request a re-test from a finding page. The backend queues a verification scan against the latest stored source snapshot for that project."
          />
        ) : (
          <ul className="panel divide-y divide-hairline">
            {runs.map((run) => (
              <li key={run.id} className="flex items-center justify-between gap-3 px-4 py-3">
                <Link
                  href={`/app/findings/${run.finding_id}`}
                  className="font-mono text-[11.5px] text-fog hover:text-lavender"
                >
                  finding {run.finding_id.slice(0, 8)}
                </Link>
                <div className="flex items-center gap-3">
                  <span className="font-mono text-[10px] text-ash">
                    {new Date(run.created_at).toLocaleString()}
                  </span>
                  <Pill
                    tone={
                      run.status === "passed"
                        ? "live"
                        : run.status === "failed"
                          ? "danger"
                          : "warn"
                    }
                  >
                    {run.status}
                  </Pill>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
