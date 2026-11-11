"use client";

import { useEffect, useState } from "react";

import { createApiClient } from "@/lib/api/client";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

type Profile = {
  id: string;
  name: string;
  version: string | null;
  confidence: string;
  supported_checks: string[];
  unsupported: string[];
};

export function FrameworkPanel({ projectId }: { projectId: string }) {
  const [state, setState] = useState<
    | { kind: "loading" }
    | { kind: "error"; message: string }
    | { kind: "ready"; profiles: Profile[]; detectedFrom: string }
  >({ kind: "loading" });

  useEffect(() => {
    let cancelled = false;
    const api = createApiClient(getSupabaseBrowserClient());
    void api.projectFrameworks(projectId).then((response) => {
      if (cancelled) return;
      if (response.error) {
        setState({ kind: "error", message: response.error.message });
        return;
      }
      setState({
        kind: "ready",
        profiles: response.data.frameworks,
        detectedFrom: response.data.detected_from,
      });
    });
    return () => {
      cancelled = true;
    };
  }, [projectId]);

  return (
    <section className="panel p-5">
      <div className="flex items-center justify-between gap-2">
        <h2 className="mono text-ash">Detected frameworks</h2>
        <span className="mono-sm text-ash">adapter output</span>
      </div>

      {state.kind === "loading" ? (
        <p className="mt-3 font-mono text-[11px] text-ash">Reading the stored source snapshot…</p>
      ) : state.kind === "error" ? (
        <p className="mt-3 font-mono text-[11px] text-amber-200">{state.message}</p>
      ) : state.profiles.length === 0 ? (
        <p className="mt-3 font-mono text-[11px] leading-relaxed text-ash">
          No framework identified ({state.detectedFrom}). Detection is not a claim
          about coverage; upload a source archive to inspect the stack.
        </p>
      ) : (
        <ul className="mt-3 space-y-3">
          {state.profiles.map((profile) => (
            <li key={profile.id} className="border-l border-violet/40 pl-3">
              <p className="text-[13px] text-fog">
                {profile.name}
                {profile.version ? ` ${profile.version}` : ""}
                <span className="ml-2 font-mono text-[10px] uppercase tracking-[0.12em] text-ash">
                  {profile.confidence} confidence
                </span>
              </p>
              <p className="mt-1 font-mono text-[10px] text-ash">
                checks: {profile.supported_checks.join(", ")}
              </p>
              {profile.unsupported.length > 0 ? (
                <ul className="mt-1 space-y-0.5 font-mono text-[10px] leading-relaxed text-ash">
                  {profile.unsupported.map((item) => (
                    <li key={item}>· not covered: {item}</li>
                  ))}
                </ul>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      <p className="mt-3 font-mono text-[10px] text-ash">
        Source: {state.kind === "ready" ? state.detectedFrom : "—"}. Detection reads
        manifests and file names only; no project code is executed.
      </p>
    </section>
  );
}
