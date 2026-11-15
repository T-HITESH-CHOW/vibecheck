"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";

import {
  createApiClient,
  type ReportOutput,
  type ReportRecord,
} from "@/lib/api/client";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

type ReportType = "client" | "technical" | "executive";

type ScanOption = {
  id: string;
  project_id: string;
  project_name: string;
  status: string;
  created_at: string;
  findings_total: number | null;
};

const TYPES: Array<{ value: ReportType; label: string; hint: string }> = [
  {
    value: "technical",
    label: "Technical assessment",
    hint: "Every finding with scanner, rule, file and evidence reference.",
  },
  {
    value: "executive",
    label: "Executive report",
    hint: "Stakeholder summary. Never includes raw evidence snippets.",
  },
  {
    value: "client",
    label: "Client security report",
    hint: "Client-facing findings and remediation, no internal tooling detail.",
  },
];

const OUTPUTS: Array<{ output: ReportOutput; label: string; type: string }> = [
  { output: "json", label: "JSON", type: "application/json" },
  { output: "html", label: "HTML", type: "text/html" },
  { output: "pdf", label: "PDF", type: "application/pdf" },
];

/**
 * Generate a report from any stored scan in the workspace.
 *
 * The backend renders from persisted scan and finding rows, so the preview and
 * every download describe the same data. Nothing is generated client-side.
 */
export function ReportBuilder({ scans }: { scans: ScanOption[] }) {
  const router = useRouter();
  const [scanId, setScanId] = useState(scans[0]?.id ?? "");
  const [reportType, setReportType] = useState<ReportType>("technical");
  const [version, setVersion] = useState(1);
  const [pending, setPending] = useState(false);
  const [downloading, setDownloading] = useState<ReportOutput | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<ReportRecord | null>(null);

  const api = () => createApiClient(getSupabaseBrowserClient());
  const selected = scans.find((row) => row.id === scanId) ?? null;

  async function onGenerate() {
    if (!scanId) {
      setError("Choose a scan first.");
      return;
    }
    setPending(true);
    setError(null);
    const response = await api().createReport(scanId, reportType, version);
    setPending(false);
    if (response.error) {
      setError(response.error.message);
      return;
    }
    setReport(response.data.report);
    router.refresh();
  }

  async function onDownload(output: ReportOutput, mime: string) {
    if (!scanId) {
      setError("Choose a scan first.");
      return;
    }
    setDownloading(output);
    setError(null);
    const response = await api().downloadReport(scanId, {
      reportType,
      output,
      version,
    });
    setDownloading(null);

    if (response.error) {
      setError(response.error.message);
      return;
    }

    const filename =
      response.data.filename ??
      `vibecheck-${scanId.slice(0, 8)}-${reportType}-v${version}.${output}`;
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
    <section className="panel p-5">
      <h2 className="display-sub text-fog">Generate a report</h2>
      <p className="body-copy mt-1 max-w-2xl text-[13px]">
        Pick the run to report on. A scan that is still queued has no stored
        findings yet, so download after the worker finishes.
      </p>

      {error ? (
        <p
          role="alert"
          className="mt-3 border border-red-500/30 bg-red-500/10 px-3 py-2 font-mono text-[11px] leading-relaxed text-red-200"
        >
          {error}
        </p>
      ) : null}

      <div className="mt-4 grid gap-3 sm:grid-cols-2">
        <label className="block sm:col-span-2">
          <span className="mono-sm text-ash">Scan</span>
          <select
            value={scanId}
            onChange={(event) => {
              setScanId(event.target.value);
              setReport(null);
            }}
            className="mt-1 block h-10 w-full border border-hairline bg-void px-3 font-mono text-[12px] text-fog outline-none focus:border-violet-bright/60"
          >
            {scans.length === 0 ? <option value="">No scan stored</option> : null}
            {scans.map((row) => (
              <option key={row.id} value={row.id}>
                {row.project_name} · {new Date(row.created_at).toLocaleDateString()} ·{" "}
                {row.status} · {row.findings_total ?? 0} findings · {row.id.slice(0, 8)}
              </option>
            ))}
          </select>
        </label>

        <label className="block">
          <span className="mono-sm text-ash">Report type</span>
          <select
            value={reportType}
            onChange={(event) => setReportType(event.target.value as ReportType)}
            className="mt-1 block h-10 w-full border border-hairline bg-void px-3 font-mono text-[12px] text-fog outline-none focus:border-violet-bright/60"
          >
            {TYPES.map((row) => (
              <option key={row.value} value={row.value}>
                {row.label}
              </option>
            ))}
          </select>
        </label>

        <label className="block">
          <span className="mono-sm text-ash">Version</span>
          <input
            type="number"
            min={1}
            max={99}
            value={version}
            onChange={(event) =>
              setVersion(Math.min(99, Math.max(1, Number(event.target.value) || 1)))
            }
            className="mt-1 block h-10 w-full border border-hairline bg-void px-3 font-mono text-[12px] text-fog outline-none focus:border-violet-bright/60"
          />
        </label>
      </div>

      <p className="mt-3 font-mono text-[10.5px] leading-relaxed text-ash">
        {TYPES.find((row) => row.value === reportType)?.hint}
        {selected ? ` · selected run has ${selected.findings_total ?? 0} stored finding(s).` : ""}
      </p>

      <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-hairline pt-4">
        <button
          type="button"
          onClick={onGenerate}
          disabled={pending || !scanId}
          className="btn btn-primary h-9 px-3 disabled:opacity-50"
        >
          {pending ? "Recording…" : "Generate report"}
        </button>
        <span className="mono-sm text-ash">Download</span>
        {OUTPUTS.map((item) => (
          <button
            key={item.output}
            type="button"
            onClick={() => onDownload(item.output, item.type)}
            disabled={downloading !== null || !scanId}
            className="btn btn-outline h-9 px-3 disabled:opacity-50"
          >
            {downloading === item.output ? "…" : item.label}
          </button>
        ))}
      </div>

      {report ? (
        <p className="mt-3 font-mono text-[10.5px] text-ash">
          Snapshot recorded: {report.report_type} v{report.version} · {report.status}.{" "}
          <button
            type="button"
            onClick={() => router.push(`/app/reports/${report.id}`)}
            className="text-lavender underline-offset-2 hover:underline"
          >
            Open it
          </button>
        </p>
      ) : null}
    </section>
  );
}
