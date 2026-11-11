"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { createApiClient } from "@/lib/api/client";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

export function ContractActions({
  contractId,
  contractVersionId,
  canApprove,
  hasDraft,
}: {
  contractId: string;
  contractVersionId: string | null;
  canApprove: boolean;
  hasDraft: boolean;
}) {
  const router = useRouter();
  const [pending, setPending] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function run(kind: "approve" | "version") {
    setPending(kind);
    setError(null);
    const api = createApiClient(getSupabaseBrowserClient());
    const response =
      kind === "approve" && contractVersionId
        ? await api.approveContractVersion(contractId, contractVersionId)
        : await api.createContractVersion(contractId);
    setPending(null);
    if (response.error) {
      setError(response.error.message);
      return;
    }
    router.refresh();
  }

  return (
    <div className="space-y-2">
      {error ? (
        <p role="alert" className="border border-red-500/30 bg-red-500/10 px-3 py-2 font-mono text-[11px] text-red-200">
          {error}
        </p>
      ) : null}
      <div className="flex flex-wrap gap-2">
        {canApprove && hasDraft && contractVersionId ? (
          <button
            type="button"
            onClick={() => run("approve")}
            disabled={pending !== null}
            className="btn btn-primary h-9 px-3 disabled:opacity-50"
          >
            {pending === "approve" ? "Approving…" : "Approve draft version"}
          </button>
        ) : null}
        <button
          type="button"
          onClick={() => run("version")}
          disabled={pending !== null}
          className="btn btn-outline h-9 px-3 disabled:opacity-50"
        >
          {pending === "version" ? "Creating…" : "Create new draft version"}
        </button>
      </div>
      <p className="font-mono text-[10px] leading-relaxed text-ash">
        Approval is a human decision. An approved version cannot be edited; create
        a new version to change a requirement.
      </p>
    </div>
  );
}
