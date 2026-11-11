import Link from "next/link";

import { ContractForm } from "@/components/contracts/ContractForm";
import { EmptyState, PageHeader, Pill, SetupNotice } from "@/components/app/ui";
import { can, requireSession } from "@/lib/data/context";

export const metadata = { title: "Security contracts" };

type ContractRow = {
  id: string;
  name: string;
  description: string | null;
  status: string;
  current_version: number;
  project_id: string | null;
  created_at: string;
};

export default async function ContractsPage() {
  const { supabase, workspace, role } = await requireSession();
  if (!workspace) return null;

  const [contractsRes, projectsRes] = await Promise.all([
    supabase
      .from("security_contracts")
      .select("id, name, description, status, current_version, project_id, created_at")
      .eq("workspace_id", workspace.id)
      .order("created_at", { ascending: false }),
    supabase
      .from("projects")
      .select("id, name")
      .eq("workspace_id", workspace.id)
      .order("name", { ascending: true }),
  ]);

  const contracts = (contractsRes.data ?? []) as unknown as ContractRow[];
  const projects = (projectsRes.data ?? []) as unknown as Array<{ id: string; name: string }>;
  const canCreate = can(role, "analyst");

  return (
    <div>
      <PageHeader
        eyebrow="Security contracts"
        title="Expectations that can be tested"
        description="A contract turns approved security expectations into versioned requirements. Verification references an exact version, and an approved version is immutable."
        actions={
          <Link href="/app/verification" className="btn btn-outline h-9 px-3">
            Run verification
          </Link>
        }
      />

      {contractsRes.error ? (
        <SetupNotice detail={contractsRes.error.message} />
      ) : contracts.length === 0 ? (
        <EmptyState
          title="No contract exists yet"
          body="Create a draft contract, add requirements and approve it. Until a version is approved, verification has nothing to reference."
        />
      ) : (
        <div className="panel mb-6 overflow-hidden">
          <table className="w-full border-collapse text-left">
            <thead className="border-b border-hairline bg-elevated/40">
              <tr className="mono-sm text-ash">
                <th className="px-4 py-2.5 font-normal">Contract</th>
                <th className="px-4 py-2.5 font-normal">Status</th>
                <th className="px-4 py-2.5 font-normal">Version</th>
                <th className="px-4 py-2.5 font-normal">Created</th>
                <th className="px-4 py-2.5" />
              </tr>
            </thead>
            <tbody className="divide-y divide-hairline/60">
              {contracts.map((contract) => (
                <tr key={contract.id} className="hover:bg-white/[0.02]">
                  <td className="px-4 py-3">
                    <Link
                      href={`/app/contracts/${contract.id}`}
                      className="text-[13.5px] text-fog hover:text-lavender"
                    >
                      {contract.name}
                    </Link>
                    {contract.description ? (
                      <span className="mt-0.5 block max-w-md truncate font-mono text-[10px] text-ash">
                        {contract.description}
                      </span>
                    ) : null}
                  </td>
                  <td className="px-4 py-3">
                    <Pill tone={contract.status === "approved" ? "live" : "warn"}>
                      {contract.status}
                    </Pill>
                  </td>
                  <td className="px-4 py-3 font-mono text-[11px] text-muted">
                    v{contract.current_version}
                  </td>
                  <td className="px-4 py-3 font-mono text-[10.5px] text-ash">
                    {new Date(contract.created_at).toLocaleDateString()}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <Link
                      href={`/app/contracts/${contract.id}`}
                      className="mono-sm text-lavender hover:text-fog"
                    >
                      Open
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {canCreate ? (
        <ContractForm workspaceId={workspace.id} projects={projects} />
      ) : (
        <div className="panel p-5">
          <p className="mono-sm text-ash">Read-only role</p>
          <p className="body-copy mt-2 text-[13px]">
            Owners, admins and analysts can draft contracts. Approval requires an
            owner or admin.
          </p>
        </div>
      )}
    </div>
  );
}
