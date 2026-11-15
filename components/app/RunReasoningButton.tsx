"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { createApiClient } from "@/lib/api/client";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

export function RunReasoningButton({ findingId }: { findingId: string }) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run() {
    setPending(true);
    setError(null);
    const result = await createApiClient(getSupabaseBrowserClient()).reasonFinding(findingId);
    setPending(false);
    if (result.error) {
      setError(result.error.message);
      return;
    }
    router.refresh();
  }

  return (
    <div>
      <button
        type="button"
        onClick={run}
        disabled={pending}
        className="btn btn-outline h-8 px-3 disabled:opacity-50"
      >
        {pending ? "Analysing…" : "Run AI analysis"}
      </button>
      <p className="mt-2 font-mono text-[10px] leading-relaxed text-ash">
        {error
          ? error
          : "OmniRoute receives the stored finding, its evidence and the pinned source file. It never receives tokens, other workspaces or the whole repository."}
      </p>
    </div>
  );
}
