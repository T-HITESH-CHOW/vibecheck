import Link from "next/link";
import { notFound } from "next/navigation";

import { ReceiptDownload } from "@/components/evidence/ReceiptDownload";
import { PageHeader, Pill, SetupNotice } from "@/components/app/ui";
import { requireSession } from "@/lib/data/context";
import { REQUIREMENT_STATUS_TONE } from "@/lib/contracts";

export const metadata = { title: "Verification run" };

type Run = {
  id: string;
  project_id: string;
  kind: string;
  status: string;
  fixture_version: string | null;
  summary: { total?: number; passed?: number; failed?: number; headline?: string } | null;
  created_at: string;
  completed_at: string | null;
  contract_version_id: string | null;
  projects: { name: string } | { name: string }[] | null;
};

type Result = {
  id: string;
  requirement_key: string | null;
  scenario_key: string;
  status: string;
  expected: string | null;
  actual: string | null;
  error_detail: string | null;
  evidence: Record<string, unknown> | null;
};

type Receipt = {
  id: string;
  payload: {
    decisions?: Array<{ requirement_key: string; state: string; reason: string }>;
    overall?: { state?: string; reason?: string };
    limitations?: string[];
    previous_assessment?: Record<string, unknown> | null;
  };
};

export default async function VerificationRunPage({
  params,
}: {
  params: Promise<{ runId: string }>;
}) {
  const { runId } = await params;
  const { supabase, workspace } = await requireSession();
  if (!workspace) return null;

  const { data, error } = await supabase
    .from("contract_verification_runs")
    .select(
      "id, project_id, kind, status, fixture_version, summary, created_at, completed_at, contract_version_id, projects(name)",
    )
    .eq("id", runId)
    .eq("workspace_id", workspace.id)
    .maybeSingle();

  if (error) return <SetupNotice detail={error.message} />;
  if (!data) notFound();

  const run = data as unknown as Run;
  const project = Array.isArray(run.projects) ? run.projects[0] : run.projects;

  const [{ data: resultData }, { data: receiptData }] = await Promise.all([
    supabase
      .from("contract_verification_results")
      .select("id, requirement_key, scenario_key, status, expected, actual, error_detail, evidence")
      .eq("run_id", run.id)
      .order("created_at", { ascending: true }),
    supabase
      .from("security_receipts")
      .select("id, payload")
      .eq("verification_run_id", run.id)
      .maybeSingle(),
  ]);

  const results = (resultData ?? []) as unknown as Result[];
  const receipt = receiptData as unknown as Receipt | null;
  const decisions = receipt?.payload?.decisions ?? [];
  const overall = receipt?.payload?.overall;

  return (
    <div>
      <PageHeader
        eyebrow={`${run.kind.replace(/_/g, " ")} · ${run.status}`}
        title={project?.name ?? "Verification run"}
        description={`${run.summary?.headline ?? "No summary was stored."} Fixture ${run.fixture_version ?? "not recorded"}.`}
        actions={
          <>
            <Link href="/app/verification" className="btn btn-outline h-9 px-3">
              All verification
            </Link>
            <Link href="/app/evidence" className="btn btn-outline h-9 px-3">
              Evidence explorer
            </Link>
          </>
        }
      />

      <div className="mb-5 flex flex-wrap items-center gap-3">
        <Pill tone={run.status === "completed" ? "live" : "warn"}>{run.status}</Pill>
        <span className="font-mono text-[10.5px] text-ash">
          created {new Date(run.created_at).toLocaleString()}
          {run.completed_at ? ` · finished ${new Date(run.completed_at).toLocaleString()}` : ""}
        </span>
        <ReceiptDownload runId={run.id} />
      </div>

      <div className="grid gap-5 lg:grid-cols-[1.4fr_1fr]">
        <section>
          <h2 className="mono mb-3 text-ash">Scenario results</h2>
          {results.length === 0 ? (
            <div className="panel p-5 font-mono text-[11.5px] text-ash">
              No result rows were stored. Without a result row the run cannot
              support any decision.
            </div>
          ) : (
            <ul className="panel divide-y divide-hairline">
              {results.map((result) => (
                <li key={result.id} className="px-4 py-3">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <p className="font-mono text-[11.5px] text-fog">{result.scenario_key}</p>
                      <p className="font-mono text-[10px] text-ash">
                        {result.requirement_key ?? "no requirement key"} · expected{" "}
                        {result.expected ?? "—"} · actual {result.actual ?? "—"}
                      </p>
                    </div>
                    <Pill tone={result.status === "passed" ? "live" : "danger"}>
                      {result.status}
                    </Pill>
                  </div>
                  {result.error_detail ? (
                    <p className="mt-1 font-mono text-[10px] text-red-300">{result.error_detail}</p>
                  ) : null}
                </li>
              ))}
            </ul>
          )}
          <p className="mt-3 font-mono text-[10px] leading-relaxed text-ash">
            These scenarios run against the bundled synthetic fixture. They are
            evidence about the verification engine, not about customer code.
          </p>
        </section>

        <aside className="space-y-4">
          <section className="panel p-5">
            <h2 className="mono mb-3 text-ash">Requirement decisions</h2>
            {decisions.length === 0 ? (
              <p className="font-mono text-[10.5px] leading-relaxed text-ash">
                No contract version was attached, so no decision was recorded.
              </p>
            ) : (
              <>
                <div className="mb-3 flex items-center gap-2">
                  <Pill tone={REQUIREMENT_STATUS_TONE[overall?.state ?? ""] ?? "muted"}>
                    {overall?.state ?? "unverified"}
                  </Pill>
                  <span className="font-mono text-[10px] text-ash">{overall?.reason ?? ""}</span>
                </div>
                <ul className="space-y-2">
                  {decisions.map((decision) => (
                    <li key={decision.requirement_key}>
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate font-mono text-[10.5px] text-muted">
                          {decision.requirement_key}
                        </span>
                        <Pill tone={REQUIREMENT_STATUS_TONE[decision.state] ?? "muted"}>
                          {decision.state}
                        </Pill>
                      </div>
                      <p className="mt-0.5 font-mono text-[9.5px] leading-relaxed text-ash">
                        {decision.reason}
                      </p>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </section>

          <section className="panel p-5">
            <h2 className="mono mb-2 text-ash">Limitations</h2>
            <ul className="space-y-1.5 font-mono text-[10px] leading-relaxed text-ash">
              {(receipt?.payload?.limitations ?? [
                "No receipt was stored for this run, so limitations cannot be listed.",
              ]).map((item) => (
                <li key={item}>· {item}</li>
              ))}
            </ul>
          </section>

          {receipt?.payload?.previous_assessment ? (
            <section className="panel p-5">
              <h2 className="mono mb-2 text-ash">Compared with the previous receipt</h2>
              <pre className="overflow-x-auto font-mono text-[10px] leading-relaxed text-muted">
                {JSON.stringify(receipt.payload.previous_assessment, null, 2)}
              </pre>
            </section>
          ) : null}
        </aside>
      </div>
    </div>
  );
}
