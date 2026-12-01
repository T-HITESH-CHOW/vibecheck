import Link from "next/link";

import { AiOperationsPanel } from "@/components/omniroute/AiOperationsPanel";
import { PlanBuilder } from "@/components/omniroute/PlanBuilder";
import { PageHeader, Pill, SetupNotice } from "@/components/app/ui";
import { can, requireSession } from "@/lib/data/context";

export const metadata = { title: "OmniRoute" };

type Health = {
  status?: string;
  omniroute?: boolean;
  supabase?: boolean;
  service_role?: boolean;
  detail?: string;
};

type Capabilities = {
  scanners?: Record<string, unknown>;
  limits?: Record<string, number>;
};

type GatewayHealth = {
  configured: boolean;
  reachable: boolean | null;
  base_url_set?: boolean;
  api_key_set?: boolean;
  model?: string;
  models?: string[];
  status?: number;
  detail?: string;
};

type ToolRow = {
  id: string;
  name: string;
  purpose: string;
  available: boolean;
  unavailable_reason: string | null;
  execution_status: string;
  version: string;
  permissions: string[];
};

type PlanRow = {
  id: string;
  project_id: string;
  objective: string;
  status: string;
  source: string;
  created_at: string;
  plan: { steps?: Array<{ id: string; tool: string; reason: string }> };
};

type ExecutionRow = {
  id: string;
  plan_id: string;
  tool: string;
  status: string;
  detail: string | null;
  error_message: string | null;
  created_at: string;
};

/**
 * Reads public backend metadata for the page header cards.
 *
 * Two limits matter here. The first request to a cold backend can take several
 * seconds (the tool registry probes the scanner binaries), and this used to
 * block the entire route render — the browser sat on the previous page with no
 * feedback. A short timeout plus a brief shared cache keeps a console
 * navigation bounded and stops every visit paying the cold start again. None of
 * these endpoints carries workspace data.
 */
const PROBE_TIMEOUT_MS = 3000;

async function probe<T>(
  path: string,
  revalidate = 30,
  token?: string | null,
): Promise<{ data: T | null; error: string | null }> {
  const origin = (
    process.env.BACKEND_PUBLIC_URL ??
    process.env.NEXT_PUBLIC_BACKEND_URL ??
    ""
  ).replace(/\/+$/, "");

  if (!origin) return { data: null, error: "BACKEND_PUBLIC_URL is not configured." };

  try {
    const response = await fetch(`${origin}${path}`, {
      headers: token ? { authorization: `Bearer ${token}` } : undefined,
      next: { revalidate },
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
    if (!response.ok) return { data: null, error: `${path} returned ${response.status}.` };
    return { data: (await response.json()) as T, error: null };
  } catch {
    return { data: null, error: `Could not reach ${origin}${path}.` };
  }
}

export default async function OmniRoutePage() {
  const { supabase, workspace, role } = await requireSession();
  if (!workspace) return null;

  // The gateway probe is authenticated on the backend: it performs an outbound
  // request with the operator's provider key, so it must not be anonymous.
  const {
    data: { session },
  } = await supabase.auth.getSession();
  const accessToken = session?.access_token ?? null;

  const [health, capabilities, gateway, tools, plansRes, executionsRes, projectsRes, versionsRes, contractsRes, findingsRes] =
    await Promise.all([
      probe<Health>("/health", 10),
      probe<Capabilities>("/v1/capabilities"),
      probe<GatewayHealth>("/v1/integrations/omniroute", 30, accessToken),
      probe<{ tools: ToolRow[] }>("/v1/omniroute/tools"),
      supabase
        .from("omniroute_plans")
        .select("id, project_id, objective, status, source, created_at, plan")
        .eq("workspace_id", workspace.id)
        .order("created_at", { ascending: false })
        .limit(5),
      supabase
        .from("omniroute_executions")
        .select("id, plan_id, tool, status, detail, error_message, created_at")
        .eq("workspace_id", workspace.id)
        .order("created_at", { ascending: false })
        .limit(10),
      supabase
        .from("projects")
        .select("id, name")
        .eq("workspace_id", workspace.id)
        .order("name", { ascending: true }),
      supabase
        .from("security_contract_versions")
        .select("id, version, contract_id")
        .eq("workspace_id", workspace.id)
        .eq("status", "approved")
        .order("approved_at", { ascending: false })
        .limit(20),
      supabase.from("security_contracts").select("id, name").eq("workspace_id", workspace.id),
      supabase
        .from("findings")
        .select("id, title, severity")
        .eq("workspace_id", workspace.id)
        .order("created_at", { ascending: false })
        .limit(20),
    ]);

  const aiConfigured = health.data?.omniroute === true;
  const reachable = gateway.data?.reachable ?? null;
  const toolRows = tools.data?.tools ?? [];
  const plans = (plansRes.data ?? []) as unknown as PlanRow[];
  const executions = (executionsRes.data ?? []) as unknown as ExecutionRow[];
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
        eyebrow="AI gateway · orchestration"
        title="OmniRoute"
        description="The planner reads the approved contract, the detected stack and the installed tools. A model is optional and can only reorder permitted steps; without one the deterministic plan runs."
        actions={
          <Link href="/app/evidence" className="btn btn-outline h-9 px-3">
            Evidence explorer
          </Link>
        }
      />

      <div className="mb-5 grid gap-3 sm:grid-cols-3">
        <div className="panel p-4">
          <p className="mono-sm text-ash">Backend</p>
          <p className="mt-2 text-[14px] text-fog">{health.data ? "reachable" : "unreachable"}</p>
          <p className="mt-1 font-mono text-[10px] text-ash">
            {health.error ?? `/health → ${health.data?.status ?? "unknown"}`}
          </p>
        </div>
        <div className="panel p-4">
          <p className="mono-sm text-ash">Gateway</p>
          <p className="mt-2 text-[14px] text-fog">
            {aiConfigured ? "configured" : "not configured"} ·{" "}
            {reachable === null ? "not probed" : reachable ? "reachable" : "unreachable"}
          </p>
          <p className="mt-1 font-mono text-[10px] text-ash">
            {gateway.error ?? gateway.data?.detail ?? "Based on OMNIROUTE_BASE_URL / API key presence."}
          </p>
        </div>
        <div className="panel p-4">
          <p className="mono-sm text-ash">Registered tools</p>
          <p className="mt-2 text-[14px] text-fog">
            {toolRows.length ? `${toolRows.filter((tool) => tool.available).length}/${toolRows.length} available` : "unknown"}
          </p>
          <p className="mt-1 font-mono text-[10px] text-ash">
            {tools.error ?? "/v1/omniroute/tools"}
          </p>
        </div>
      </div>

      <div className="mb-6">
        <PlanBuilder workspaceId={workspace.id} projects={projects} versions={versions} />
      </div>

      <div className="mb-6">
        <AiOperationsPanel
          workspaceId={workspace.id}
          findings={(findingsRes.data ?? []) as unknown as Array<{
            id: string;
            title: string;
            severity: string;
          }>}
          canWrite={can(role, "developer")}
        />
      </div>

      <section className="panel mb-5 p-5">
        <h2 className="mono mb-3 text-ash">Tool registry</h2>
        {toolRows.length === 0 ? (
          <p className="font-mono text-[11.5px] text-ash">
            The registry did not answer, so tool availability is unknown — not assumed
            available.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left">
              <thead className="border-b border-hairline">
                <tr className="mono-sm text-ash">
                  <th className="px-2 py-2 font-normal">Tool</th>
                  <th className="px-2 py-2 font-normal">Purpose</th>
                  <th className="px-2 py-2 font-normal">Permission</th>
                  <th className="px-2 py-2 font-normal">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-hairline/60">
                {toolRows.map((tool) => (
                  <tr key={tool.id}>
                    <td className="px-2 py-2 font-mono text-[11px] text-fog">
                      {tool.id}
                      <span className="ml-1 text-[9px] text-ash">{tool.version}</span>
                    </td>
                    <td className="px-2 py-2 font-mono text-[10px] leading-relaxed text-ash">
                      {tool.purpose}
                    </td>
                    <td className="px-2 py-2 font-mono text-[10px] text-ash">
                      {tool.permissions.join(", ")}
                    </td>
                    <td className="px-2 py-2">
                      <Pill tone={tool.available ? "live" : "muted"}>{tool.execution_status}</Pill>
                      {!tool.available && tool.unavailable_reason ? (
                        <p className="mt-0.5 font-mono text-[9.5px] text-ash">
                          {tool.unavailable_reason}
                        </p>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <div className="grid gap-5 lg:grid-cols-2">
        <section>
          <h2 className="mono mb-3 text-ash">Recent plans</h2>
          {plansRes.error ? (
            <SetupNotice detail={plansRes.error.message} />
          ) : plans.length === 0 ? (
            <div className="panel p-5 font-mono text-[11px] text-ash">
              No plan has been created in this workspace yet.
            </div>
          ) : (
            <ul className="panel divide-y divide-hairline">
              {plans.map((plan) => (
                <li key={plan.id} className="px-4 py-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <p className="truncate text-[12.5px] text-fog">
                        {plan.objective || "Untitled plan"}
                      </p>
                      <p className="font-mono text-[10px] text-ash">
                        {plan.id.slice(0, 8)} · {plan.source} ·{" "}
                        {plan.plan?.steps?.length ?? 0} step(s) ·{" "}
                        {new Date(plan.created_at).toLocaleDateString()}
                      </p>
                    </div>
                    <Pill tone={plan.status === "completed" ? "live" : plan.status === "failed" ? "danger" : "warn"}>
                      {plan.status}
                    </Pill>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section>
          <h2 className="mono mb-3 text-ash">Latest executions</h2>
          {executionsRes.error ? (
            <SetupNotice detail={executionsRes.error.message} />
          ) : executions.length === 0 ? (
            <div className="panel p-5 font-mono text-[11px] text-ash">
              No step has executed yet. Running a plan stores one row per step,
              including skipped steps and their reason.
            </div>
          ) : (
            <ul className="panel divide-y divide-hairline">
              {executions.map((execution) => (
                <li key={execution.id} className="px-4 py-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px] text-fog">{execution.tool}</span>
                    <Pill
                      tone={
                        execution.status === "completed"
                          ? "live"
                          : execution.status === "failed" || execution.status === "timeout"
                            ? "danger"
                            : "muted"
                      }
                    >
                      {execution.status}
                    </Pill>
                  </div>
                  <p className="mt-0.5 font-mono text-[10px] leading-relaxed text-ash">
                    {execution.detail ?? "no detail"}
                    {execution.error_message ? ` — ${execution.error_message}` : ""}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <section className="panel mt-5 p-5">
        <h2 className="mono mb-2 text-ash">Scanner availability</h2>
        {!capabilities.data?.scanners ? (
          <p className="font-mono text-[11.5px] text-ash">
            The capability endpoint did not answer, so availability is unknown.
          </p>
        ) : (
          <ul className="grid gap-1 sm:grid-cols-2">
            {Object.entries(capabilities.data.scanners).map(([name, value]) => (
              <li key={name} className="flex items-center justify-between font-mono text-[11px]">
                <span className="text-muted">{name}</span>
                <Pill tone={value === true ? "live" : "muted"}>
                  {value === true ? "available" : String(value)}
                </Pill>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="panel mt-4 p-5">
        <h2 className="mono mb-2 text-ash">Model provider</h2>
        {gateway.data?.models && gateway.data.models.length > 0 ? (
          <ul className="space-y-1 font-mono text-[11px] text-muted">
            {gateway.data.models.map((model) => (
              <li key={model}>· {model}</li>
            ))}
          </ul>
        ) : (
          <p className="font-mono text-[11px] leading-relaxed text-ash">
            No model list was returned. Without a configured, reachable gateway the
            deterministic planner is used and the console says so. Process control
            stays absent: a hosted backend cannot manage a process on your machine.
          </p>
        )}
        {can(role, "developer") ? null : (
          <p className="mt-2 font-mono text-[10px] text-ash">
            Your role can read plans and executions but not create or execute one.
          </p>
        )}
      </section>
    </div>
  );
}
