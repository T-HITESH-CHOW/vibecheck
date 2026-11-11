import { Pill } from "@/components/app/ui";
import { REQUIREMENT_STATUS_TONE } from "@/lib/contracts";
import { getSupabaseServerClient } from "@/lib/supabase/server";

/**
 * Latest stored decision per requirement, read from verification results.
 * Nothing is computed client-side and nothing is assumed passed.
 */
export async function RequirementStatusPanel({
  contractId,
  requirements,
}: {
  contractId: string;
  requirements: Array<{ key: string }>;
}) {
  if (requirements.length === 0) {
    return (
      <section className="panel p-5">
        <h2 className="mono mb-2 text-ash">Last decisions</h2>
        <p className="font-mono text-[11px] text-ash">
          No requirement exists yet, so there is nothing to decide.
        </p>
      </section>
    );
  }

  const supabase = await getSupabaseServerClient();
  const { data: versions } = await supabase
    .from("security_contract_versions")
    .select("id")
    .eq("contract_id", contractId);

  const versionIds = (versions ?? []).map((row) => (row as { id: string }).id);
  if (versionIds.length === 0) {
    return (
      <section className="panel p-5">
        <h2 className="mono mb-2 text-ash">Last decisions</h2>
        <p className="font-mono text-[11px] text-ash">No version row exists for this contract.</p>
      </section>
    );
  }

  const { data: results } = await supabase
    .from("contract_verification_results")
    .select("requirement_key, status, scenario_key, created_at")
    .in("requirement_key", requirements.map((requirement) => requirement.key))
    .order("created_at", { ascending: false })
    .limit(200);

  const latest = new Map<string, { status: string; scenario: string | null; created_at: string }>();
  for (const row of (results ?? []) as Array<{
    requirement_key: string | null;
    status: string;
    scenario_key: string | null;
    created_at: string;
  }>) {
    if (!row.requirement_key || latest.has(row.requirement_key)) continue;
    latest.set(row.requirement_key, {
      status: row.status,
      scenario: row.scenario_key,
      created_at: row.created_at,
    });
  }

  return (
    <section className="panel p-5">
      <h2 className="mono mb-3 text-ash">Last decisions</h2>
      {latest.size === 0 ? (
        <p className="font-mono text-[10.5px] leading-relaxed text-ash">
          No verification result references these requirements yet. Run the
          tenant-isolation proof against an approved version to produce evidence.
        </p>
      ) : (
        <ul className="space-y-2">
          {requirements.map((requirement) => {
            const decision = latest.get(requirement.key);
            return (
              <li key={requirement.key} className="flex items-center justify-between gap-2">
                <span className="truncate font-mono text-[10.5px] text-muted">
                  {requirement.key}
                </span>
                <Pill tone={decision ? REQUIREMENT_STATUS_TONE[decision.status] ?? "muted" : "muted"}>
                  {decision?.status ?? "unverified"}
                </Pill>
              </li>
            );
          })}
        </ul>
      )}
      <p className="mt-3 font-mono text-[9.5px] leading-relaxed text-ash">
        Stored scenario results only. A missing row is unverified, not passed.
      </p>
    </section>
  );
}
