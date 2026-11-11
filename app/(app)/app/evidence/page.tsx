import Link from "next/link";

import { ReceiptDownload } from "@/components/evidence/ReceiptDownload";
import { EmptyState, PageHeader, Pill, SetupNotice } from "@/components/app/ui";
import { requireSession } from "@/lib/data/context";
import { REQUIREMENT_STATUS_TONE } from "@/lib/contracts";

export const metadata = { title: "Evidence explorer" };

type Plan = {
  id: string;
  project_id: string;
  objective: string;
  status: string;
  source: string;
  created_at: string;
  plan: { steps?: Array<{ id: string; tool: string; reason: string; available: boolean }> };
};

type Execution = {
  id: string;
  plan_id: string;
  tool: string;
  status: string;
  attempt?: number;
  attempts: number | null;
  duration_ms: number | null;
  detail: string | null;
  error_message: string | null;
  created_at: string;
};

type Run = {
  id: string;
  project_id: string;
  kind: string;
  status: string;
  summary: { passed?: number; total?: number } | null;
  created_at: string;
};

type Result = {
  id: string;
  run_id: string;
  requirement_key: string | null;
  scenario_key: string;
  status: string;
  expected: string | null;
  actual: string | null;
  created_at: string;
};

type Receipt = {
  id: string;
  verification_run_id: string | null;
  created_at: string;
  project_id: string;
};

export default async function EvidencePage() {
  const { supabase, workspace } = await requireSession();
  if (!workspace) return null;

  const [plansRes, executionsRes, runsRes, resultsRes, receiptsRes] = await Promise.all([
    supabase
      .from("omniroute_plans")
      .select("id, project_id, objective, status, source, created_at, plan")
      .eq("workspace_id", workspace.id)
      .order("created_at", { ascending: false })
      .limit(10),
    supabase
      .from("omniroute_executions")
      .select("id, plan_id, tool, status, attempts, duration_ms, detail, error_message, created_at")
      .eq("workspace_id", workspace.id)
      .order("created_at", { ascending: false })
      .limit(60),
    supabase
      .from("contract_verification_runs")
      .select("id, project_id, kind, status, summary, created_at")
      .eq("workspace_id", workspace.id)
      .order("created_at", { ascending: false })
      .limit(10),
    supabase
      .from("contract_verification_results")
      .select("id, run_id, requirement_key, scenario_key, status, expected, actual, created_at")
      .eq("workspace_id", workspace.id)
      .order("created_at", { ascending: false })
      .limit(60),
    supabase
      .from("security_receipts")
      .select("id, verification_run_id, created_at, project_id")
      .eq("workspace_id", workspace.id)
      .order("created_at", { ascending: false })
      .limit(20),
  ]);

  const problem =
    plansRes.error ?? executionsRes.error ?? runsRes.error ?? resultsRes.error ?? receiptsRes.error;
  if (problem) {
    return (
      <div>
        <PageHeader
          eyebrow="Evidence"
          title="Every conclusion traces to an execution"
          description="Read-only view of stored plans, executions, verification results and receipts."
        />
        <SetupNotice detail={problem.message} />
      </div>
    );
  }

  const plans = (plansRes.data ?? []) as unknown as Plan[];
  const executions = (executionsRes.data ?? []) as unknown as Execution[];
  const runs = (runsRes.data ?? []) as unknown as Run[];
  const results = (resultsRes.data ?? []) as unknown as Result[];
  const receipts = (receiptsRes.data ?? []) as unknown as Receipt[];

  return (
    <div>
      <PageHeader
        eyebrow="Evidence explorer"
        title="Every conclusion traces to an execution"
        description="Plans, tool executions, verification results and receipts, read from stored rows. Nothing here is synthesised for display."
        actions={
          <Link href="/app/omniroute" className="btn btn-outline h-9 px-3">
            OmniRoute
          </Link>
        }
      />

      <section className="mb-8">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="mono text-ash">Assessment plans</h2>
          <span className="mono-sm text-ash">{plans.length} recent</span>
        </div>
        {plans.length === 0 ? (
          <EmptyState
            title="No plan has been created"
            body="Create a plan in OmniRoute from an approved contract. The plan, its reasons and every execution are stored."
          />
        ) : (
          <ul className="panel divide-y divide-hairline">
            {plans.map((plan) => (
              <li key={plan.id} className="px-4 py-3">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0">
                    <p className="text-[13px] text-fog">{plan.objective || "Untitled plan"}</p>
                    <p className="mt-0.5 font-mono text-[10px] text-ash">
                      {plan.id.slice(0, 8)} · {plan.source} ·{" "}
                      {new Date(plan.created_at).toLocaleString()} ·{" "}
                      {plan.plan?.steps?.length ?? 0} step(s)
                    </p>
                  </div>
                  <Pill tone={plan.status === "completed" ? "live" : plan.status === "failed" ? "danger" : "warn"}>
                    {plan.status}
                  </Pill>
                </div>
                {plan.plan?.steps?.length ? (
                  <ul className="mt-2 space-y-1">
                    {plan.plan.steps.map((step) => (
                      <li key={step.id} className="font-mono text-[10px] leading-relaxed text-ash">
                        · {step.tool} — {step.reason}
                        {step.available ? "" : " (unavailable)"}
                      </li>
                    ))}
                  </ul>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="mb-8">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="mono text-ash">Tool executions</h2>
          <span className="mono-sm text-ash">{executions.length} recent</span>
        </div>
        {executions.length === 0 ? (
          <div className="panel p-5 font-mono text-[11.5px] text-ash">
            No execution record exists yet. Executing a plan writes one row per step,
            including skipped steps.
          </div>
        ) : (
          <div className="panel overflow-x-auto">
            <table className="w-full border-collapse text-left">
              <thead className="border-b border-hairline bg-elevated/40">
                <tr className="mono-sm text-ash">
                  <th className="px-3 py-2 font-normal">Tool</th>
                  <th className="px-3 py-2 font-normal">Status</th>
                  <th className="px-3 py-2 font-normal">Attempts</th>
                  <th className="px-3 py-2 font-normal">Detail</th>
                  <th className="px-3 py-2 font-normal">When</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-hairline/60">
                {executions.map((execution) => (
                  <tr key={execution.id}>
                    <td className="px-3 py-2 font-mono text-[11px] text-fog">{execution.tool}</td>
                    <td className="px-3 py-2">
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
                    </td>
                    <td className="px-3 py-2 font-mono text-[10.5px] text-muted">
                      {execution.attempts ?? 0}
                    </td>
                    <td className="px-3 py-2 font-mono text-[10px] text-ash">
                      {execution.detail ?? "—"}
                      {execution.error_message ? ` — ${execution.error_message}` : ""}
                    </td>
                    <td className="px-3 py-2 font-mono text-[10px] text-ash">
                      {new Date(execution.created_at).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="mb-8">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="mono text-ash">Verification results</h2>
          <span className="mono-sm text-ash">{results.length} recent</span>
        </div>
        {results.length === 0 ? (
          <div className="panel p-5 font-mono text-[11.5px] text-ash">
            No verification scenario result is stored yet.
          </div>
        ) : (
          <ul className="panel divide-y divide-hairline">
            {results.map((result) => (
              <li key={result.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5">
                <div className="min-w-0">
                  <p className="font-mono text-[11px] text-fog">{result.scenario_key}</p>
                  <p className="font-mono text-[10px] text-ash">
                    {result.requirement_key ?? "no requirement key"} · expected{" "}
                    {result.expected ?? "—"} / actual {result.actual ?? "—"} · run{" "}
                    {result.run_id.slice(0, 8)}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <Pill tone={REQUIREMENT_STATUS_TONE[result.status] ?? "muted"}>
                    {result.status}
                  </Pill>
                  <Link
                    href={`/app/verification/runs/${result.run_id}`}
                    className="mono-sm text-lavender hover:text-fog"
                  >
                    Run
                  </Link>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section>
        <div className="mb-3 flex items-center justify-between">
          <h2 className="mono text-ash">Security receipts</h2>
          <span className="mono-sm text-ash">{receipts.length} stored</span>
        </div>
        {receipts.length === 0 ? (
          <div className="panel p-5 font-mono text-[11.5px] text-ash">
            No receipt has been generated. A receipt is stored when a contract
            verification run completes.
          </div>
        ) : (
          <ul className="panel divide-y divide-hairline">
            {receipts.map((receipt) => (
              <li key={receipt.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5">
                <div>
                  <p className="font-mono text-[11px] text-fog">
                    receipt {receipt.id.slice(0, 8)}
                  </p>
                  <p className="font-mono text-[10px] text-ash">
                    {new Date(receipt.created_at).toLocaleString()}
                    {receipt.verification_run_id
                      ? ` · run ${receipt.verification_run_id.slice(0, 8)}`
                      : ""}
                  </p>
                </div>
                {receipt.verification_run_id ? (
                  <ReceiptDownload runId={receipt.verification_run_id} />
                ) : (
                  <span className="mono-sm text-ash">no run reference</span>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
