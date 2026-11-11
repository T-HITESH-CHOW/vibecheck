import Link from "next/link";
import { notFound } from "next/navigation";

import { ContractActions } from "@/components/contracts/ContractActions";
import { PageHeader, Pill, SetupNotice } from "@/components/app/ui";
import { RequirementStatusPanel } from "@/components/contracts/RequirementStatusPanel";
import { can, requireSession } from "@/lib/data/context";
import { CATEGORY_LABEL } from "@/lib/contracts";

export const metadata = { title: "Contract" };

type Contract = {
  id: string;
  name: string;
  description: string | null;
  status: string;
  current_version: number;
  project_id: string | null;
  created_by: string | null;
  created_at: string;
};

type Version = {
  id: string;
  version: number;
  status: string;
  requirements_count: number;
  approved_at: string | null;
  created_at: string;
};

type Requirement = {
  id: string;
  key: string;
  category: string;
  title: string;
  statement: string;
  severity: string;
  component_globs: string[] | null;
};

export default async function ContractDetailPage({
  params,
}: {
  params: Promise<{ contractId: string }>;
}) {
  const { contractId } = await params;
  const { supabase, workspace, role } = await requireSession();
  if (!workspace) return null;

  const { data, error } = await supabase
    .from("security_contracts")
    .select("id, name, description, status, current_version, project_id, created_by, created_at")
    .eq("id", contractId)
    .eq("workspace_id", workspace.id)
    .maybeSingle();

  if (error) return <SetupNotice detail={error.message} />;
  if (!data) notFound();

  const contract = data as unknown as Contract;

  const { data: versionData } = await supabase
    .from("security_contract_versions")
    .select("id, version, status, requirements_count, approved_at, created_at")
    .eq("contract_id", contract.id)
    .order("version", { ascending: false });

  const versions = (versionData ?? []) as unknown as Version[];
  const current = versions.find((version) => version.version === contract.current_version) ?? versions[0];

  const { data: requirementData } = current
    ? await supabase
        .from("security_requirements")
        .select("id, key, category, title, statement, severity, component_globs")
        .eq("contract_version_id", current.id)
        .order("sort_order", { ascending: true })
    : { data: [] as Requirement[] };

  const requirements = (requirementData ?? []) as unknown as Requirement[];

  return (
    <div>
      <PageHeader
        eyebrow={`Contract · v${contract.current_version} · ${contract.status}`}
        title={contract.name}
        description={
          contract.description ??
          "No description was stored for this contract. Requirements are their own record."
        }
        actions={
          <>
            <Link href="/app/contracts" className="btn btn-outline h-9 px-3">
              All contracts
            </Link>
            <Link href="/app/verification" className="btn btn-outline h-9 px-3">
              Verify
            </Link>
          </>
        }
      />

      <div className="grid gap-5 lg:grid-cols-[1.5fr_1fr]">
        <div className="space-y-5">
          <section>
            <div className="mb-3 flex items-center justify-between">
              <h2 className="mono text-ash">Requirements · v{current?.version ?? contract.current_version}</h2>
              <Pill tone={current?.status === "approved" ? "live" : "warn"}>
                {current?.status ?? "none"}
              </Pill>
            </div>
            {requirements.length === 0 ? (
              <div className="panel p-5 font-mono text-[11.5px] text-ash">
                This version has no requirement rows. An empty contract cannot be
                approved or verified.
              </div>
            ) : (
              <ul className="panel divide-y divide-hairline">
                {requirements.map((requirement) => (
                  <li key={requirement.id} className="px-4 py-3">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0">
                        <p className="text-[13.5px] text-fog">{requirement.title}</p>
                        <p className="mt-0.5 font-mono text-[10px] text-ash">
                          {requirement.key} · {CATEGORY_LABEL[requirement.category] ?? requirement.category} ·{" "}
                          {requirement.severity}
                        </p>
                      </div>
                      <Pill tone={requirement.severity === "critical" ? "danger" : "muted"}>
                        {requirement.severity}
                      </Pill>
                    </div>
                    <p className="body-copy mt-2 text-[12.5px]">{requirement.statement}</p>
                    {requirement.component_globs && requirement.component_globs.length > 0 ? (
                      <p className="mt-1.5 font-mono text-[10px] text-ash">
                        components: {requirement.component_globs.join(", ")}
                      </p>
                    ) : (
                      <p className="mt-1.5 font-mono text-[10px] text-ash">
                        no component globs declared — change impact cannot be mapped
                      </p>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section>
            <h2 className="mono mb-3 text-ash">Version history</h2>
            <ul className="panel divide-y divide-hairline">
              {versions.map((version) => (
                <li key={version.id} className="flex items-center justify-between gap-3 px-4 py-2.5">
                  <div>
                    <p className="font-mono text-[11.5px] text-fog">
                      v{version.version} · {version.requirements_count} requirement(s)
                    </p>
                    <p className="font-mono text-[10px] text-ash">
                      created {new Date(version.created_at).toLocaleDateString()}
                      {version.approved_at
                        ? ` · approved ${new Date(version.approved_at).toLocaleDateString()}`
                        : ""}
                    </p>
                  </div>
                  <Pill tone={version.status === "approved" ? "live" : "warn"}>
                    {version.status}
                  </Pill>
                </li>
              ))}
            </ul>
          </section>
        </div>

        <aside className="space-y-4">
          <section className="panel p-5">
            <h2 className="mono mb-3 text-ash">Lifecycle</h2>
            <ContractActions
              contractId={contract.id}
              contractVersionId={current?.id ?? null}
              canApprove={can(role, "admin")}
              hasDraft={current?.status === "draft"}
            />
          </section>

          <RequirementStatusPanel contractId={contract.id} requirements={requirements} />

          <section className="panel p-5">
            <h2 className="mono mb-2 text-ash">Rules</h2>
            <ul className="space-y-1.5 font-mono text-[10.5px] leading-relaxed text-ash">
              <li>· Drafts may be edited; approved versions may not.</li>
              <li>· Approval requires an owner or admin.</li>
              <li>· Verification records the exact version it tested.</li>
              <li>· A requirement with no registered tool stays unsupported.</li>
            </ul>
          </section>
        </aside>
      </div>
    </div>
  );
}
