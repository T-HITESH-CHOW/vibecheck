"use client";

import type { ScanSelection } from "@/lib/api/client";
import { cn } from "@/lib/cn";

export type ScanSelectionState = {
  semgrep: boolean;
  trivy: boolean;
  checkov: boolean;
  syft: boolean;
  depth: "light" | "standard" | "deep";
  excludeText: string;
};

export const DEFAULT_SELECTION: ScanSelectionState = {
  semgrep: true,
  trivy: true,
  checkov: true,
  syft: true,
  depth: "standard",
  excludeText: "",
};

/** Registry scanners that are always part of a run unless an engine is switched off. */
const BASE_SCANNERS = ["native_secrets", "static_checks", "gitleaks", "osv"];

/** The optional deep engines, each mapped to the job kind the backend queues. */
const DEEP_ENGINES = [
  {
    key: "trivy" as const,
    label: "Trivy",
    categories: "IaC misconfiguration and secret patterns (Dockerfile, Kubernetes, Terraform)",
  },
  {
    key: "checkov" as const,
    label: "Checkov",
    categories: "Infrastructure-as-code policy checks across Docker, Kubernetes, Terraform, CloudFormation, Helm and Actions",
  },
  {
    key: "syft" as const,
    label: "Syft",
    categories: "Software bill of materials: what is installed, not what is vulnerable",
  },
];

/**
 * Turns the form state into the exact request body. Switching Semgrep off is a
 * real scan change: the backend receives a selection without it, so no Semgrep
 * job is queued and the report cannot imply its coverage.
 */
export function toScanSelection(state: ScanSelectionState): ScanSelection {
  const exclude = state.excludeText
    .split(/[,\n]/)
    .map((item) => item.trim())
    .filter(Boolean)
    .slice(0, 20);

  const scanners = [
    ...BASE_SCANNERS,
    ...DEEP_ENGINES.filter((engine) => state[engine.key]).map((engine) => engine.key),
    ...(state.semgrep ? ["semgrep"] : []),
  ];

  return {
    scanners,
    semgrep: {
      enabled: state.semgrep,
      depth: state.depth,
      exclude,
    },
  };
}

const DEPTHS: Array<{ id: ScanSelectionState["depth"]; label: string; note: string }> = [
  { id: "light", label: "Light", note: "≤ 500 KB per file" },
  { id: "standard", label: "Standard", note: "≤ 2 MB per file" },
  { id: "deep", label: "Deep", note: "≤ 5 MB per file" },
];

export function ScanSelectionFields({
  value,
  onChange,
  disabled = false,
}: {
  value: ScanSelectionState;
  onChange: (next: ScanSelectionState) => void;
  disabled?: boolean;
}) {
  return (
    <fieldset className="rounded-lg border border-hairline p-4" disabled={disabled}>
      <legend className="mono px-2 text-ash">Scanners</legend>

      <label className="flex items-start gap-3">
        <input
          type="checkbox"
          checked={value.semgrep}
          onChange={(event) => onChange({ ...value, semgrep: event.target.checked })}
          className="mt-1 h-4 w-4 accent-[var(--color-violet)]"
        />
        <span>
          <span className="block text-[13px] text-fog">Semgrep source analysis</span>
          <span className="mt-0.5 block font-mono text-[10.5px] leading-relaxed text-ash">
            Rule-based review of Python, JavaScript, TypeScript, Java, Go, PHP, Ruby and
            C/C++. If it is unavailable or switched off, the report says so instead of
            counting it as a clean result.
          </span>
        </span>
      </label>

      <div className="mt-4 border-t border-hairline pt-3">
        <p className="mono-sm text-ash">Deep security assessment engines</p>
        <p className="mt-1 font-mono text-[10px] leading-relaxed text-ash">
          Each engine is optional. One that is not installed is skipped and the run is
          marked PARTIAL — it is never counted as a clean result.
        </p>
        <ul className="mt-3 space-y-2">
          {DEEP_ENGINES.map((engine) => (
            <li key={engine.key}>
              <label className="flex items-start gap-3">
                <input
                  type="checkbox"
                  checked={value[engine.key]}
                  onChange={(event) =>
                    onChange({ ...value, [engine.key]: event.target.checked })
                  }
                  className="mt-1 h-4 w-4 accent-[var(--color-violet)]"
                />
                <span>
                  <span className="block text-[13px] text-fog">{engine.label}</span>
                  <span className="mt-0.5 block font-mono text-[10.5px] leading-relaxed text-ash">
                    {engine.categories}
                  </span>
                </span>
              </label>
            </li>
          ))}
        </ul>
      </div>

      <div className="mt-4 grid gap-3 sm:grid-cols-[auto_1fr] sm:items-start">
        <div>
          <span className="mono-sm block text-ash">Depth</span>
          <div className="mt-1.5 flex gap-1.5">
            {DEPTHS.map((depth) => (
              <button
                key={depth.id}
                type="button"
                disabled={!value.semgrep}
                aria-pressed={value.depth === depth.id}
                onClick={() => onChange({ ...value, depth: depth.id })}
                title={depth.note}
                className={cn(
                  "h-8 border px-2.5 font-mono text-[10px] uppercase tracking-[0.12em] transition-colors disabled:opacity-40",
                  value.depth === depth.id
                    ? "border-violet/50 bg-violet/15 text-lavender"
                    : "border-hairline text-muted hover:text-fog",
                )}
              >
                {depth.label}
              </button>
            ))}
          </div>
        </div>

        <label className="block">
          <span className="mono-sm text-ash">Extra exclusions (optional)</span>
          <input
            value={value.excludeText}
            onChange={(event) => onChange({ ...value, excludeText: event.target.value })}
            placeholder="generated/, third_party/"
            className="mt-1 block h-9 w-full border border-hairline bg-void px-3 font-mono text-[11.5px] text-fog outline-none focus:border-violet-bright/60 disabled:opacity-40"
          />
        </label>
      </div>
    </fieldset>
  );
}
