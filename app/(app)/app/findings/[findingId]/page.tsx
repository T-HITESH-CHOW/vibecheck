import Link from "next/link";
import { notFound } from "next/navigation";

import { FixNowButton } from "@/components/app/FixNowButton";
import { RunReasoningButton } from "@/components/app/RunReasoningButton";
import { PageHeader, Pill, SetupNotice, SeverityDot } from "@/components/app/ui";
import { requestVerificationAction } from "@/lib/actions";
import { requireSession } from "@/lib/data/context";

export const metadata = { title: "Finding" };

type Finding = {
  id: string;
  project_id: string;
  scan_id: string | null;
  severity: string;
  status: string;
  category: string;
  title: string;
  description: string | null;
  file_path: string | null;
  line_start: number | null;
  line_end: number | null;
  rule_id: string | null;
  scanner: string;
  scanner_version: string | null;
  confidence: string;
  remediation: string | null;
  redacted_evidence: string | null;
  verified_at: string | null;
  created_at: string;
  updated_at: string;
  projects: { name: string } | { name: string }[] | null;
};

type Evidence = {
  id: string;
  kind: string;
  file_path: string | null;
  line_start: number | null;
  snippet: string | null;
  created_at: string;
};

type Verification = {
  id: string;
  status: string;
  notes: string | null;
  created_at: string;
  completed_at: string | null;
};

export default async function FindingDetailPage({
  params,
}: {
  params: Promise<{ findingId: string }>;
}) {
  const { findingId } = await params;
  const { supabase, workspace } = await requireSession();
  if (!workspace) return null;

  const { data, error } = await supabase
    .from("findings")
    .select(
      "id, project_id, scan_id, severity, status, category, title, description, file_path, line_start, line_end, rule_id, scanner, scanner_version, confidence, remediation, redacted_evidence, verified_at, created_at, updated_at, projects(name)",
    )
    .eq("id", findingId)
    .eq("workspace_id", workspace.id)
    .maybeSingle();

  if (error) return <SetupNotice detail={error.message} />;
  if (!data) notFound();

  const finding = data as unknown as Finding;
  const project = Array.isArray(finding.projects) ? finding.projects[0] : finding.projects;

  const [
    { data: evidenceData },
    { data: verificationData },
    { data: sourceData },
    { data: reasoningData },
  ] = await Promise.all([
      supabase
        .from("finding_evidence")
        .select("id, kind, file_path, line_start, snippet, created_at")
        .eq("finding_id", finding.id)
        .limit(20),
      supabase
        .from("verification_runs")
        .select("id, status, notes, created_at, completed_at")
        .eq("finding_id", finding.id)
        .order("created_at", { ascending: false }),
      supabase
        .from("project_sources")
        .select("id, label, created_at")
        .eq("project_id", finding.project_id)
        .order("created_at", { ascending: false })
        .limit(1)
        .maybeSingle(),
      supabase
        .from("ai_reasoning_sessions")
        .select("created_at, status, model, labels, answer")
        .eq("finding_id", finding.id)
        .order("created_at", { ascending: false })
        .limit(1)
        .maybeSingle(),
    ]);

  const evidence = (evidenceData ?? []) as unknown as Evidence[];
  const verifications = (verificationData ?? []) as unknown as Verification[];
  const source = sourceData as { id: string; label: string | null } | null;
  const reasoning = reasoningData as {
    created_at: string;
    status: string;
    model: string | null;
    labels: string[] | null;
    answer: {
      sections?: Record<string, string>;
      evidence_refs?: string[];
      unsupported_refs?: string[];
      limitations?: string[];
      ai_available?: boolean;
    } | null;
  } | null;

  const fixable = Boolean(finding.file_path) && evidence.length > 0 && Boolean(source);

  return (
    <div className="max-w-4xl">
      <PageHeader
        eyebrow={`${finding.scanner} · ${finding.category}`}
        title={finding.title}
        description={project?.name ?? "Project"}
        actions={
          <>
            <FixNowButton
              findingId={finding.id}
              eligible={fixable}
              reason={
                !finding.file_path
                  ? "No stored source location, so there is no code to patch."
                  : evidence.length === 0
                    ? "No scanner evidence is stored, so a patch could not be grounded."
                    : "No stored source snapshot exists to pin a patch to."
              }
            />
            <Link
              href={`/app/findings?projectId=${finding.project_id}`}
              className="btn btn-outline h-9 px-3"
            >
              Project findings
            </Link>
          </>
        }
      />

      <div className="mb-6 flex flex-wrap items-center gap-2.5">
        <span className="flex items-center gap-1.5 font-mono text-[10.5px] uppercase tracking-[0.14em] text-muted">
          <SeverityDot severity={finding.severity} />
          {finding.severity}
        </span>
        <Pill>{finding.confidence} confidence</Pill>
        <Pill tone={finding.status === "verified" ? "live" : "warn"}>
          {finding.status.replace(/_/g, " ")}
        </Pill>
        {finding.verified_at ? (
          <span className="font-mono text-[10px] text-ash">
            verified {new Date(finding.verified_at).toLocaleDateString()}
          </span>
        ) : (
          <span className="font-mono text-[10px] text-ash">not verified</span>
        )}
      </div>

      <div className="grid gap-5 md:grid-cols-[1.4fr_1fr]">
        <div className="space-y-5">
          <section className="panel p-5">
            <h2 className="mono mb-2 text-ash">Description</h2>
            <p className="font-mono text-[12px] leading-relaxed text-muted">
              {finding.description ?? "No description stored for this finding."}
            </p>
          </section>

          <section className="panel p-5">
            <h2 className="mono mb-2 text-ash">Evidence</h2>
            {evidence.length === 0 ? (
              <p className="font-mono text-[11.5px] leading-relaxed text-ash">
                No evidence rows stored. A finding without stored evidence cannot be
                validated — it stays a scanner observation.
              </p>
            ) : (
              <ul className="space-y-3">
                {evidence.map((item) => (
                  <li key={item.id} className="border-l border-violet/40 pl-3">
                    <p className="mono-sm text-ash">
                      {item.kind}
                      {item.file_path
                        ? ` · ${item.file_path}${item.line_start ? `:${item.line_start}` : ""}`
                        : ""}
                    </p>
                    {item.snippet ? (
                      <pre className="code-surface mt-2 overflow-x-auto p-2.5 text-[11px]">
                        {item.snippet}
                      </pre>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="panel p-5">
            <h2 className="mono mb-2 text-ash">Remediation</h2>
            <p className="font-mono text-[12px] leading-relaxed text-muted">
              {finding.remediation ??
                "No remediation guidance stored. It is written only when the analysis produced it."}
            </p>
          </section>

          <section className="panel p-5">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <h2 className="mono text-ash">AI security reasoning</h2>
              {reasoning ? (
                <span className="font-mono text-[9.5px] text-ash">
                  {reasoning.model ?? "deterministic"} · {new Date(reasoning.created_at).toLocaleString()}
                </span>
              ) : null}
            </div>

            {!reasoning ? (
              <p className="font-mono text-[11.5px] leading-relaxed text-ash">
                No analysis is stored for this finding yet. Run it from the panel on the right — the
                result is saved with its evidence references and limitations.
              </p>
            ) : (
              <div className="space-y-3">
                <div className="flex flex-wrap gap-1.5">
                  {(reasoning.labels ?? []).map((label) => (
                    <span
                      key={label}
                      className="border border-violet/30 bg-violet/10 px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.12em] text-lavender"
                    >
                      {label.replace(/_/g, " ")}
                    </span>
                  ))}
                </div>
                {[
                  ["Plain language", reasoning.answer?.sections?.plain],
                  ["Technical", reasoning.answer?.sections?.technical],
                  ["Root cause", reasoning.answer?.sections?.root_cause],
                  ["Impact", reasoning.answer?.sections?.impact],
                  ["Uncertainty", reasoning.answer?.sections?.uncertainty],
                  ["How to verify", reasoning.answer?.sections?.verification],
                ].map(([label, value]) =>
                  value ? (
                    <div key={label as string}>
                      <p className="mono-sm text-ash">{label}</p>
                      <p className="mt-1 font-mono text-[11.5px] leading-relaxed text-muted">{value}</p>
                    </div>
                  ) : null,
                )}
                <p className="font-mono text-[10px] text-ash">
                  {reasoning.answer?.evidence_refs?.length ?? 0} evidence reference(s)
                  {reasoning.answer?.unsupported_refs?.length
                    ? ` · ${reasoning.answer.unsupported_refs.length} unsupported reference(s) dropped`
                    : ""}
                </p>
                {reasoning.answer?.limitations?.length ? (
                  <ul className="border-t border-hairline pt-2">
                    {reasoning.answer.limitations.map((item) => (
                      <li key={item} className="font-mono text-[10px] leading-relaxed text-ash">
                        limitation: {item}
                      </li>
                    ))}
                  </ul>
                ) : null}
              </div>
            )}
          </section>
        </div>

        <aside className="space-y-4">
          <section className="panel p-5">
            <h2 className="mono mb-3 text-ash">Source of record</h2>
            <dl className="space-y-2 font-mono text-[11px]">
              <div className="flex justify-between gap-3">
                <dt className="text-ash">Rule</dt>
                <dd className="truncate text-muted">{finding.rule_id ?? "—"}</dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-ash">Scanner</dt>
                <dd className="text-muted">
                  {finding.scanner}
                  {finding.scanner_version ? ` ${finding.scanner_version}` : ""}
                </dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-ash">Location</dt>
                <dd className="truncate text-muted">
                  {finding.file_path
                    ? `${finding.file_path}${finding.line_start ? `:${finding.line_start}` : ""}`
                    : "—"}
                </dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-ash">Detected</dt>
                <dd className="text-muted">
                  {new Date(finding.created_at).toLocaleDateString()}
                </dd>
              </div>
            </dl>
          </section>

          <section className="panel p-5">
            <h2 className="mono mb-2 text-ash">Analysis</h2>
            <RunReasoningButton findingId={finding.id} />
          </section>

          <section className="panel p-5">
            <h2 className="mono mb-2 text-ash">Verification</h2>
            {verifications.length === 0 ? (
              <p className="font-mono text-[11px] leading-relaxed text-ash">
                No verification run has been requested for this finding.
              </p>
            ) : (
              <ul className="space-y-2">
                {verifications.map((run) => (
                  <li key={run.id} className="font-mono text-[11px]">
                    <span className="text-lavender">{run.status}</span>
                    <span className="ml-2 text-ash">
                      {new Date(run.created_at).toLocaleString()}
                    </span>
                  </li>
                ))}
              </ul>
            )}

            <form action={requestVerificationAction} className="mt-4">
              <input type="hidden" name="finding_id" value={finding.id} />
              <button
                type="submit"
                disabled={!source}
                className="btn btn-outline h-9 w-full px-3 disabled:opacity-40"
              >
                Re-test this finding
              </button>
            </form>
            <p className="mt-2 font-mono text-[10px] leading-relaxed text-ash">
              {source
                ? `Uses the latest stored source (${source.label ?? source.id.slice(0, 8)}). The backend re-checks membership before queuing.`
                : "No source snapshot is stored for this project, so a re-test cannot be requested yet."}
            </p>
          </section>
        </aside>
      </div>
    </div>
  );
}
