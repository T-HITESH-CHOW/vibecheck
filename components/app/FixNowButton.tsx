"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { createApiClient } from "@/lib/api/client";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

/**
 * Opens the AutoFix workflow for one finding.
 *
 * The button is only usable when the server side of the page determined the
 * finding is eligible (a source location, stored evidence and a pinned source).
 * When it is not, the reason is rendered instead of a control that would fail.
 */
export function FixNowButton({
  findingId,
  eligible,
  reason,
  compact = false,
}: {
  findingId: string;
  eligible: boolean;
  reason?: string;
  compact?: boolean;
}) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!eligible) {
    return (
      <span
        className="mono-sm text-ash"
        title={reason ?? "This finding cannot be fixed from code."}
      >
        {compact ? "Not fixable" : (reason ?? "This finding cannot be fixed from code.")}
      </span>
    );
  }

  async function onClick() {
    setPending(true);
    setError(null);
    const api = createApiClient(getSupabaseBrowserClient());
    const result = await api.createAutofix(findingId);

    if (result.error) {
      setPending(false);
      setError(result.error.message);
      return;
    }
    router.push(`/app/autofix/${result.data.proposal.id}`);
  }

  return (
    <span className="inline-flex flex-col items-start gap-1">
      <button
        type="button"
        onClick={onClick}
        disabled={pending}
        className={
          compact
            ? "mono-sm border border-violet/40 bg-violet/15 px-2 py-1 text-lavender hover:bg-violet/25 disabled:opacity-50"
            : "btn btn-primary h-9 px-3 disabled:opacity-60"
        }
      >
        {pending ? "Preparing…" : "Fix Now"}
      </button>
      {error ? (
        <span role="alert" className="max-w-[240px] font-mono text-[10px] leading-relaxed text-red-300">
          {error}
        </span>
      ) : null}
    </span>
  );
}
