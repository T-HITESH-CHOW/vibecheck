"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { createApiClient } from "@/lib/api/client";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

/**
 * Review actions for one AutoFix proposal.
 *
 * Approval is deliberately two steps: opening the confirmation panel is not
 * enough, the reviewer has to confirm they read the diff. `approve` sends
 * `confirm: true` only from that second step, and the backend rejects anything
 * else.
 */
export function AutofixActions({
  proposalId,
  status,
  approvable,
  initialDiff,
}: {
  proposalId: string;
  status: string;
  approvable: boolean;
  initialDiff: string;
}) {
  const router = useRouter();
  const [pending, setPending] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [reviewed, setReviewed] = useState(false);
  const [rejecting, setRejecting] = useState(false);
  const [rejectReason, setRejectReason] = useState("");
  const [editing, setEditing] = useState(false);
  const [diff, setDiff] = useState(initialDiff);

  async function run(label: string, action: () => Promise<{ error: { message: string } | null }>, success: string) {
    setPending(label);
    setError(null);
    setNotice(null);
    const result = await action();
    setPending(null);
    if (result.error) {
      setError(result.error.message);
      return;
    }
    setConfirming(false);
    setRejecting(false);
    setEditing(false);
    setReviewed(false);
    setNotice(success);
    router.refresh();
  }

  const api = () => createApiClient(getSupabaseBrowserClient());
  const closed = ["pr_created", "merged", "verification_pending", "verified_resolved", "rejected"].includes(status);

  return (
    <div className="space-y-4">
      {error ? (
        <p role="alert" className="border border-red-500/30 bg-red-500/10 px-3 py-2 font-mono text-[11px] leading-relaxed text-red-200">
          {error}
        </p>
      ) : null}
      {notice ? (
        <p role="status" className="border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 font-mono text-[11px] text-emerald-200">
          {notice}
        </p>
      ) : null}

      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          disabled={!approvable || closed || pending !== null}
          onClick={() => setConfirming((value) => !value)}
          className="btn btn-primary h-9 px-3 disabled:opacity-40"
          title={
            approvable
              ? "Approve the reviewed patch and create a pull request"
              : "Approval is available only after every validation check has passed"
          }
        >
          Approve and create Pull Request
        </button>

        <button
          type="button"
          disabled={closed || pending !== null}
          onClick={() =>
            run(
              "regenerate",
              async () => api().regenerateAutofix(proposalId),
              "A new proposal was generated from the pinned source.",
            )
          }
          className="btn btn-outline h-9 px-3 disabled:opacity-40"
        >
          {pending === "regenerate" ? "Regenerating…" : "Regenerate proposal"}
        </button>

        <button
          type="button"
          disabled={closed || pending !== null || !initialDiff}
          onClick={() => setEditing((value) => !value)}
          className="btn btn-outline h-9 px-3 disabled:opacity-40"
        >
          Edit patch manually
        </button>

        <button
          type="button"
          disabled={closed || pending !== null}
          onClick={() => setRejecting((value) => !value)}
          className="btn btn-outline h-9 px-3 disabled:opacity-40"
        >
          Reject proposal
        </button>

        {["pr_created", "merged"].includes(status) ? (
          <button
            type="button"
            disabled={pending !== null}
            onClick={() =>
              run(
                "verify",
                async () => api().verifyAutofix(proposalId),
                "GitHub was asked for the pull request state. A merged change queues a fresh assessment.",
              )
            }
            className="btn btn-outline h-9 px-3"
          >
            {pending === "verify" ? "Checking GitHub…" : "Check merge & queue verification"}
          </button>
        ) : null}

        {status === "verification_pending" ? (
          <button
            type="button"
            disabled={pending !== null}
            onClick={() =>
              run(
                "reconcile",
                async () => api().reconcileAutofix(proposalId),
                "The verification assessment was compared with the original finding.",
              )
            }
            className="btn btn-outline h-9 px-3"
          >
            {pending === "reconcile" ? "Comparing…" : "Reconcile verification result"}
          </button>
        ) : null}
      </div>

      {confirming ? (
        <div className="border border-violet/40 bg-violet/10 p-4">
          <p className="mono-sm text-lavender">Confirm pull request</p>
          <p className="mt-1 font-mono text-[10.5px] leading-relaxed text-muted">
            A new branch is created from the pinned commit, the reviewed patch is committed to it,
            and a pull request is opened against the base branch. Nothing is merged automatically.
          </p>
          <label className="mt-3 flex items-start gap-2 font-mono text-[10.5px] text-muted">
            <input
              type="checkbox"
              checked={reviewed}
              onChange={(event) => setReviewed(event.target.checked)}
              className="mt-0.5"
            />
            I reviewed every changed line and the validation results above.
          </label>
          <div className="mt-3 flex gap-2">
            <button
              type="button"
              disabled={!reviewed || pending !== null}
              onClick={() =>
                run(
                  "approve",
                  async () => api().approveAutofix(proposalId),
                  "GitHub confirmed the pull request.",
                )
              }
              className="btn btn-primary h-9 px-3 disabled:opacity-40"
            >
              {pending === "approve" ? "Creating branch and PR…" : "Create branch and pull request"}
            </button>
            <button type="button" onClick={() => setConfirming(false)} className="mono-sm text-ash hover:text-fog">
              Cancel
            </button>
          </div>
        </div>
      ) : null}

      {rejecting ? (
        <div className="border border-hairline bg-abyss p-4">
          <label className="block">
            <span className="mono-sm mb-2 block text-ash">Why is this proposal rejected?</span>
            <input
              value={rejectReason}
              onChange={(event) => setRejectReason(event.target.value)}
              maxLength={1000}
              placeholder="Wrong approach — the query is already parameterized elsewhere."
              className="h-9 w-full border border-hairline bg-void px-3 font-mono text-[11.5px] text-fog outline-none focus:border-lavender/60"
            />
          </label>
          <div className="mt-3 flex gap-2">
            <button
              type="button"
              disabled={pending !== null}
              onClick={() =>
                run(
                  "reject",
                  async () => api().rejectAutofix(proposalId, rejectReason),
                  "Proposal rejected. No repository change was made.",
                )
              }
              className="btn btn-outline h-9 px-3"
            >
              {pending === "reject" ? "Rejecting…" : "Reject"}
            </button>
            <button type="button" onClick={() => setRejecting(false)} className="mono-sm text-ash hover:text-fog">
              Cancel
            </button>
          </div>
        </div>
      ) : null}

      {editing ? (
        <div className="border border-hairline bg-abyss p-4">
          <label className="block">
            <span className="mono-sm mb-2 block text-ash">Unified diff</span>
            <textarea
              value={diff}
              onChange={(event) => setDiff(event.target.value)}
              rows={16}
              spellCheck={false}
              className="w-full border border-hairline bg-void px-3 py-2 font-mono text-[11px] leading-relaxed text-fog outline-none focus:border-lavender/60"
            />
          </label>
          <p className="mt-2 font-mono text-[10px] leading-relaxed text-ash">
            The edited diff is re-validated against the pinned file before it can be approved.
          </p>
          <div className="mt-3 flex gap-2">
            <button
              type="button"
              disabled={pending !== null}
              onClick={() =>
                run(
                  "edit",
                  async () => api().editAutofixPatch(proposalId, diff, "Manually edited patch"),
                  "The edited patch was re-validated.",
                )
              }
              className="btn btn-outline h-9 px-3"
            >
              {pending === "edit" ? "Validating…" : "Save and re-validate"}
            </button>
            <button type="button" onClick={() => setEditing(false)} className="mono-sm text-ash hover:text-fog">
              Cancel
            </button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
