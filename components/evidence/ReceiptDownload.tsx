"use client";

import { useState } from "react";

import { createApiClient, type ReportOutput } from "@/lib/api/client";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

const OUTPUTS: Array<{ output: ReportOutput; label: string; type: string }> = [
  { output: "json", label: "JSON", type: "application/json" },
  { output: "html", label: "HTML", type: "text/html" },
  { output: "pdf", label: "PDF", type: "application/pdf" },
];

export function ReceiptDownload({ runId }: { runId: string }) {
  const [pending, setPending] = useState<ReportOutput | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function download(output: ReportOutput, mime: string) {
    setPending(output);
    setError(null);
    const api = createApiClient(getSupabaseBrowserClient());
    const response = await api.downloadReceipt(runId, output);
    setPending(null);
    if (response.error) {
      setError(response.error.message);
      return;
    }
    const filename =
      response.data.filename ?? `vibecheck-security-receipt-${runId.slice(0, 8)}.${output}`;
    const href = URL.createObjectURL(new Blob([response.data.blob], { type: mime }));
    const anchor = document.createElement("a");
    anchor.href = href;
    anchor.download = filename;
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(href);
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="mono-sm text-ash">Security receipt</span>
      {OUTPUTS.map((item) => (
        <button
          key={item.output}
          type="button"
          onClick={() => download(item.output, item.type)}
          disabled={pending !== null}
          className="btn btn-outline h-8 px-3 disabled:opacity-50"
        >
          {pending === item.output ? "…" : item.label}
        </button>
      ))}
      {error ? <span className="font-mono text-[10px] text-red-300">{error}</span> : null}
    </div>
  );
}
