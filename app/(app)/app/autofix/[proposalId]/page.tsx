import Link from "next/link";
import { notFound } from "next/navigation";

import { AutofixActions } from "@/components/app/AutofixActions";
import { PageHeader, Pill, SeverityDot, SetupNotice } from "@/components/app/ui";
import type { ReasoningResult } from "@/lib/api/client";
import { requireSession } from "@/lib/data/context";
import { parseDiff } from "@/lib/diff";

export const metadata = { title: "AutoFix review" };

type Proposal = {
  id: string;
  project_id: string;
  finding_id: string;
  status: string;
  stage: string | null;
  blocked_reason: string | null;
  rejected_reason: string | null;
  repository_owner: string | null;
  repository_repo: string | null;
  base_branch: string | null;
  base_commit_sha: string | null;
  proposal_commit_sha: string | null;
  merged_commit_sha: string | null;
  verification_scan_id: string | null;
  model: string | null;
  confidence: string | null;
  summary: string | null;
  diff: string | null;
  reasoning: ReasoningResult | null;
  generation: {
    root_cause?: string;
    why_it_fixes?: string;
    tests?: string[];
    regressions?: string[];
    limitations?: string[];
    pinned_revision?: string;
    files_read?: string[];
  } | null;
  created_at: string;
  updated_at: string;
  approved_at: string | null;
};

type Patch = {
  id: string;
  file_path: string;
  additions: number;
  deletions: number;
  original_content: string | null;
  patched_content: string | null;
  diff: string;
};

type Validation = { id: string; check_name: string; status: string; detail: string | null };

type Pull = { number: number; url: string; branch: string; base: string | null; state: string; merge_commit_sha: string | null };

type Finding = {
  id: string;
  title: string;
  severity: string;
  status: string;
  confidence: string;
  file_path: string | null;
  line_start: number | null;
  rule_id: string | null;
  scanner: string;
  remediation: string | null;
};

const STATUS_TONE: Record<string, "live" | "warn" | "danger" | "muted"> = {
  verified_resolved: "live",
  proposed: "warn",
  pr_created: "warn",
  merged: "warn",
  verification_pending: "warn",
  blocked: "danger",
  validation_failed: "danger",
  failed: "danger",
  regression_detected: "danger",
  still_present: "danger",
};

export default async function AutofixReviewPage({
  params,
}: {
  params: Promise<{ proposalId: string }>;
}) {
  const { proposalId } = await params;
  const { supabase, workspace } = await requireSession();
  if (!workspace) return null;

  const { data, error } = await supabase
    .from("autofix_proposals")
    .select("*")
    .eq("id", proposalId)
    .eq("workspace_id", workspace.id)
    .maybeSingle();

  if (error) return <SetupNotice detail={error.message} />;
  if (!data) notFound();

  const proposal = data as unknown as Proposal;

  const [{ data: patchData }, { data: validationData }, { data: pullData }, { data: findingData }] =
    await Promise.all([
      supabase
        .from("autofix_patches")
        .select("id, file_path, additions, deletions, original_content, patched_content, diff")
        .eq("proposal_id", proposal.id)
        .order("file_path"),
      supabase
        .from("autofix_validations")
        .select("id, check_name, status, detail")
        .eq("proposal_id", proposal.id)
        .order("created_at"),
      supabase
        .from("autofix_pull_requests")
        .select("number, url, branch, base, state, merge_commit_sha")
        .eq("proposal_id", proposal.id)
        .maybeSingle(),
      supabase
        .from("findings")
        .select("id, title, severity, status, confidence, file_path, line_start, rule_id, scanner, remediation")
        .eq("id", proposal.finding_id)
        .maybeSingle(),
    ]);

  const patches = (patchData ?? []) as unknown as Patch[];
  const validations = (validationData ?? []) as unknown as Validation[];
  const pull = pullData as unknown as Pull | null;
  const finding = findingData as unknown as Finding | null;

  const reasoning = proposal.reasoning;
  const labels = reasoning?.labels ?? [];
  const generation = proposal.generation ?? {};
  const approvable =
    proposal.status === "proposed" &&
    Boolean(proposal.diff) &&
    validations.length > 0 &&
    validations.every((row) => row.status !== "failed");

  return (
    <div>
      <PageHeader
        eyebrow={`AutoFix · ${proposal.status.replace(/_/g, " ")}`}
        title={finding?.title ?? "AutoFix proposal"}
        description={
          proposal.summary ??
          "Review the pinned revision, the reasoning and the validation results before approving anything."
        }
        actions={
          <>
            {finding ? (
              <Link href={`/app/findings/${finding.id}`} className="btn btn-outline h-9 px-3">
                Open finding
              </Link>
            ) : null}
            <Link href="/app/autofix" className="btn btn-outline h-9 px-3">
              All proposals
            </Link>
          </>
        }
      />

      <div className="mb-5 flex flex-wrap items-center gap-2.5">
        <Pill tone={STATUS_TONE[proposal.status] ?? "muted"}>{proposal.status.replace(/_/g, " ")}</Pill>
        {finding ? (
          <span className="flex items-center gap-1.5 font-mono text-[10.5px] uppercase tracking-[0.12em] text-muted">
            <SeverityDot severity={finding.severity} />
            {finding.severity} · {finding.confidence} confidence
          </span>
        ) : null}
        {labels.map((label) => (
          <span
            key={label}
            className="border border-violet/30 bg-violet/10 px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.12em] text-lavender"
          >
            {label.replace(/_/g, " ")}
          </span>
        ))}
        <span className="font-mono text-[10px] text-ash">
          created {new Date(proposal.created_at).toLocaleString()}
        </span>
      </div>

      {proposal.blocked_reason ? (
        <div className="mb-5 border border-red-500/30 bg-red-500/10 px-4 py-3">
          <p className="mono-sm text-red-200">This proposal is blocked</p>
          <p className="mt-1 font-mono text-[11px] leading-relaxed text-red-100/90">
            {proposal.blocked_reason}
          </p>
          <p className="mt-2 font-mono text-[10px] leading-relaxed text-red-100/70">
            No patch was generated and nothing was sent to GitHub. Fix the blocker above and use Fix
            Now again.
          </p>
        </div>
      ) : null}

      <div className="grid gap-5 lg:grid-cols-[1.55fr_1fr]">
        <div className="space-y-5">
          <section className="panel p-5">
            <h2 className="mono mb-3 text-ash">Root cause &amp; approach</h2>
            <dl className="space-y-3">
              {[
                ["Root cause", generation.root_cause || reasoning?.sections?.root_cause],
                ["Why this change addresses it", generation.why_it_fixes || reasoning?.sections?.remediation],
                ["Technical explanation", reasoning?.sections?.technical],
                ["Uncertainty", reasoning?.sections?.uncertainty],
              ].map(([label, value]) => (
                <div key={label as string}>
                  <dt className="mono-sm text-ash">{label}</dt>
                  <dd className="mt-1 font-mono text-[11.5px] leading-relaxed text-muted">
                    {value ? value : "Not established from the stored evidence."}
                  </dd>
                </div>
              ))}
            </dl>
            {generation.regressions?.length ? (
              <div className="mt-4 border-t border-hairline pt-3">
                <p className="mono-sm text-ash">Likely regressions</p>
                <ul className="mt-1 space-y-1">
                  {generation.regressions.map((item) => (
                    <li key={item} className="font-mono text-[11px] text-muted">
                      · {item}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </section>

          <section className="panel p-5">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <h2 className="mono text-ash">Proposed changes</h2>
              <span className="font-mono text-[10px] text-ash">
                {patches.length} file(s) · pinned at{" "}
                {proposal.base_commit_sha ? proposal.base_commit_sha.slice(0, 12) : "no commit"}
              </span>
            </div>
            {patches.length === 0 ? (
              <p className="font-mono text-[11px] leading-relaxed text-ash">
                No patch is stored. A proposal only contains a diff after generation succeeded and
                the diff parsed against the pinned file.
              </p>
            ) : (
              <div className="space-y-6">
                {patches.map((patch) => {
                  const files = parseDiff(patch.diff);
                  return (
                    <div key={patch.id}>
                      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                        <p className="mono-sm text-lavender">{patch.file_path}</p>
                        <span className="font-mono text-[10px] text-ash">
                          <span className="text-emerald-300">+{patch.additions}</span>{" "}
                          <span className="text-red-300">−{patch.deletions}</span>
                        </span>
                      </div>
                      <div className="overflow-x-auto border border-hairline">
                        <table className="w-full border-collapse font-mono text-[10.5px]">
                          <thead>
                            <tr className="border-b border-hairline text-left text-ash">
                              <th className="px-2 py-1 font-normal">old</th>
                              <th className="px-2 py-1 font-normal">current</th>
                              <th className="px-2 py-1 font-normal">new</th>
                              <th className="px-2 py-1 font-normal">proposed</th>
                            </tr>
                          </thead>
                          <tbody>
                            {files.flatMap((file, fileIndex) =>
                              file.rows.map((row, rowIndex) => (
                                <tr
                                  key={`${fileIndex}-${rowIndex}`}
                                  className={
                                    row.kind === "added"
                                      ? "bg-emerald-500/10"
                                      : row.kind === "removed"
                                        ? "bg-red-500/10"
                                        : ""
                                  }
                                >
                                  <td className="w-10 border-r border-hairline px-2 py-0.5 text-right text-ash">
                                    {row.oldNumber ?? ""}
                                  </td>
                                  <td className="max-w-[340px] overflow-hidden px-2 py-0.5 text-muted">
                                    {row.oldText ?? ""}
                                  </td>
                                  <td className="w-10 border-r border-l border-hairline px-2 py-0.5 text-right text-ash">
                                    {row.newNumber ?? ""}
                                  </td>
                                  <td className="max-w-[340px] overflow-hidden px-2 py-0.5 text-fog">
                                    {row.newText ?? ""}
                                  </td>
                                </tr>
                              )),
                            )}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          <section className="panel p-5">
            <h2 className="mono mb-3 text-ash">Validation before approval</h2>
            {validations.length === 0 ? (
              <p className="font-mono text-[11px] leading-relaxed text-ash">
                No validation row is stored for this proposal, so nothing can be approved.
              </p>
            ) : (
              <ul className="divide-y divide-hairline">
                {validations.map((row) => (
                  <li key={row.id} className="flex items-start justify-between gap-3 py-2">
                    <div>
                      <p className="font-mono text-[11px] text-fog">{row.check_name.replace(/_/g, " ")}</p>
                      <p className="mt-0.5 max-w-xl font-mono text-[10px] leading-relaxed text-ash">
                        {row.detail}
                      </p>
                    </div>
                    <Pill
                      tone={
                        row.status === "passed" ? "live" : row.status === "failed" ? "danger" : "warn"
                      }
                    >
                      {row.status.replace(/_/g, " ")}
                    </Pill>
                  </li>
                ))}
              </ul>
            )}
            <p className="mt-3 border-t border-hairline pt-3 font-mono text-[10px] leading-relaxed text-ash">
              A passing validation means the patch applies to the pinned commit and clears the listed
              checks. It is not proof that the vulnerability is gone — only a new assessment can say
              that.
            </p>
          </section>

          <section className="panel p-5">
            <h2 className="mono mb-2 text-ash">AI reasoning</h2>
            {!reasoning ? (
              <p className="font-mono text-[11px] text-ash">
                No reasoning was stored with this proposal.
              </p>
            ) : (
              <div className="space-y-3">
                {[
                  ["Plain language", reasoning.sections?.plain],
                  ["Impact", reasoning.sections?.impact],
                  ["Recommended remediation", reasoning.sections?.remediation],
                  ["How to verify", reasoning.sections?.verification],
                  ["Affected component", reasoning.sections?.affected_component],
                ].map(([label, value]) => (
                  <div key={label as string}>
                    <p className="mono-sm text-ash">{label}</p>
                    <p className="mt-1 font-mono text-[11px] leading-relaxed text-muted">
                      {value ? value : "Not established from the stored evidence."}
                    </p>
                  </div>
                ))}
                <p className="font-mono text-[10px] text-ash">
                  {reasoning.model ? `model ${reasoning.model}` : "deterministic summary, no model"}{" "}
                  · evidence refs {reasoning.evidence_refs?.length ?? 0}
                  {reasoning.unsupported_refs?.length
                    ? ` · ${reasoning.unsupported_refs.length} unsupported reference(s) dropped`
                    : ""}
                </p>
                {reasoning.limitations?.length ? (
                  <ul className="border-t border-hairline pt-2">
                    {reasoning.limitations.map((item) => (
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
            <h2 className="mono mb-3 text-ash">Review actions</h2>
            <AutofixActions
              proposalId={proposal.id}
              status={proposal.status}
              approvable={approvable}
              initialDiff={proposal.diff ?? ""}
            />
            {!approvable && proposal.status === "proposed" ? (
              <p className="mt-3 font-mono text-[10px] leading-relaxed text-ash">
                Approval stays disabled while any validation check has failed.
              </p>
            ) : null}
          </section>

          <section className="panel p-5">
            <h2 className="mono mb-3 text-ash">Pinned source</h2>
            <dl className="space-y-2 font-mono text-[11px]">
              <div className="flex justify-between gap-3">
                <dt className="text-ash">Repository</dt>
                <dd className="truncate text-muted">
                  {proposal.repository_owner
                    ? `${proposal.repository_owner}/${proposal.repository_repo}`
                    : "not a GitHub source"}
                </dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-ash">Base branch</dt>
                <dd className="text-muted">{proposal.base_branch ?? "resolved at approval"}</dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-ash">Base commit</dt>
                <dd className="truncate text-muted">
                  {proposal.base_commit_sha?.slice(0, 12) ?? "none"}
                </dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-ash">Proposed commit</dt>
                <dd className="truncate text-muted">
                  {proposal.proposal_commit_sha?.slice(0, 12) ?? "not created"}
                </dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-ash">Model</dt>
                <dd className="text-muted">{proposal.model ?? "deterministic"}</dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-ash">Confidence</dt>
                <dd className="text-muted">{proposal.confidence ?? "unrated"}</dd>
              </div>
            </dl>
            {generation.files_read?.length ? (
              <p className="mt-3 border-t border-hairline pt-2 font-mono text-[10px] leading-relaxed text-ash">
                Context files: {generation.files_read.join(", ")}
              </p>
            ) : null}
          </section>

          <section className="panel p-5">
            <h2 className="mono mb-2 text-ash">Pull request</h2>
            {pull ? (
              <div className="space-y-2">
                <a
                  href={pull.url}
                  target="_blank"
                  rel="noreferrer"
                  className="font-mono text-[12px] text-lavender hover:underline"
                >
                  #{pull.number} {pull.state} ↗
                </a>
                <p className="font-mono text-[10px] text-ash">
                  {pull.branch} → {pull.base ?? "base branch"}
                </p>
                {pull.merge_commit_sha ? (
                  <p className="font-mono text-[10px] text-ash">
                    merge commit {pull.merge_commit_sha.slice(0, 12)}
                  </p>
                ) : null}
              </div>
            ) : (
              <p className="font-mono text-[11px] leading-relaxed text-ash">
                No pull request exists. Nothing has been pushed to GitHub for this proposal.
              </p>
            )}
          </section>

          <section className="panel p-5">
            <h2 className="mono mb-2 text-ash">Verification</h2>
            <p className="font-mono text-[11px] leading-relaxed text-muted">
              {proposal.verification_scan_id
                ? `Assessment ${proposal.verification_scan_id.slice(0, 8)} was queued against the merged commit.`
                : "No verification assessment yet. After the pull request is merged, check the merge and queue a fresh assessment."}
            </p>
            {finding ? (
              <p className="mt-2 font-mono text-[10px] text-ash">
                Finding state: {finding.status.replace(/_/g, " ")}
              </p>
            ) : null}
            {proposal.merged_commit_sha ? (
              <p className="mt-1 font-mono text-[10px] text-ash">
                merged at {proposal.merged_commit_sha.slice(0, 12)}
              </p>
            ) : null}
          </section>
        </aside>
      </div>
    </div>
  );
}
