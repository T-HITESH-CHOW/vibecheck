"use client";

import { useCallback, useEffect, useState } from "react";

import { createApiClient, type GitHubInstallation } from "@/lib/api/client";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

const NOTICES: Record<string, string> = {
  connected: "GitHub installation connected. Its repositories can now be assessed from a project.",
  unconfigured:
    "This website deployment cannot start the GitHub installation because GITHUB_APP_SLUG and/or GITHUB_STATE_SECRET are missing in Vercel (Production) — the assessment service's credentials are separate.",
  app_unconfigured:
    "The assessment service has no GitHub App credentials (GITHUB_APP_ID, GITHUB_PRIVATE_KEY), so the installation was not stored. Nothing was changed on your workspace.",
  state_invalid: "That GitHub return link was invalid or expired. Start the connection again.",
  installation_missing: "GitHub did not return an installation id.",
  backend_unconfigured: "BACKEND_PUBLIC_URL is not configured, so the installation could not be stored.",
  backend_unreachable: "The backend could not be reached while linking the installation.",
  connect_failed: "GitHub refused that installation, or your role does not allow connecting it.",
  forbidden: "Only owners and admins can connect a GitHub installation.",
  workspace_missing: "Choose a workspace before connecting GitHub.",
};

/**
 * Guarantees a settled promise.
 *
 * The card used to sit on "Loading installations…" forever when the request
 * never settled (a blocked cross-origin call or a stalled session read). A
 * bounded wait turns that into a message the operator can act on.
 */
function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("github-timeout")), ms);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error: unknown) => {
        clearTimeout(timer);
        reject(error);
      },
    );
  });
}

const LOAD_TIMEOUT_MS = 12_000;

export function GitHubConnection({
  workspaceId,
  canManage,
  notice,
  setup,
}: {
  workspaceId: string;
  canManage: boolean;
  notice?: string;
  setup?: { frontendProblem: string | null; backendProblem: string | null; ready: boolean };
}) {
  const setupProblems = setup
    ? [setup.frontendProblem, setup.backendProblem].filter((value): value is string => Boolean(value))
    : [];
  const connectable = setup ? setup.ready : true;
  const [installations, setInstallations] = useState<GitHubInstallation[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState<number | null>(null);

  const api = useCallback(() => createApiClient(getSupabaseBrowserClient()), []);

  const load = useCallback(async () => {
    try {
      const response = await withTimeout(
        api().listGitHubInstallations(workspaceId),
        LOAD_TIMEOUT_MS,
      );
      if (response.error) {
        setError(
          response.error.kind === "unavailable" || response.error.kind === "not_configured"
            ? "The backend is not configured for GitHub on this deployment."
            : response.error.message,
        );
        setInstallations([]);
        return;
      }
      setError(null);
      setInstallations(response.data.installations);
    } catch {
      // Never leave the card on a loading line: say what could not be read.
      setError(
        "Could not read the workspace's GitHub installations within 12s. The assessment service may be unreachable from this deployment.",
      );
      setInstallations([]);
    }
  }, [api, workspaceId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function onDisconnect(installationId: number) {
    setPending(installationId);
    try {
      const response = await withTimeout(
        api().disconnectGitHubInstallation(workspaceId, installationId),
        LOAD_TIMEOUT_MS,
      );
      if (response.error) {
        setError(response.error.message);
        return;
      }
      await load();
    } catch {
      setError("Disconnecting timed out. The installation was left unchanged.");
    } finally {
      setPending(null);
    }
  }

  return (
    <div>
      {notice && NOTICES[notice] ? (
        <p
          className={`mb-4 border px-3 py-2 font-mono text-[11px] leading-relaxed ${
            notice === "connected"
              ? "border-lavender/25 bg-violet/10 text-lavender"
              : "border-amber-500/30 bg-amber-500/10 text-amber-200"
          }`}
        >
          {NOTICES[notice]}
        </p>
      ) : null}

      {error ? (
        <p
          role="alert"
          className="mb-4 border border-red-500/30 bg-red-500/10 px-3 py-2 font-mono text-[11px] leading-relaxed text-red-200"
        >
          {error}
        </p>
      ) : null}

      {setupProblems.length > 0 ? (
        <div
          role="status"
          className="mb-4 border border-amber-500/30 bg-amber-500/10 px-3 py-2 font-mono text-[11px] leading-relaxed text-amber-200"
        >
          <p className="uppercase tracking-[0.14em]">GitHub integration unavailable on this deployment</p>
          {setupProblems.map((problem) => (
            <p key={problem} className="mt-1">
              {problem}
            </p>
          ))}
          <p className="mt-1 text-amber-200/70">
            Nothing is connected or imported while this is unresolved, and no
            credentials are created or mocked by the app.
          </p>
        </div>
      ) : null}

      {installations === null ? (
        <p className="font-mono text-[11px] text-ash">Loading installations…</p>
      ) : installations.length === 0 ? (
        <p className="font-mono text-[11px] leading-relaxed text-ash">
          No GitHub installation is connected to this workspace. Connecting grants
          read-only access to the repositories you choose on GitHub; nothing is
          imported until an assessment is started.
        </p>
      ) : (
        <ul className="divide-y divide-hairline">
          {installations.map((installation) => (
            <li
              key={installation.installation_id}
              className="flex flex-wrap items-center justify-between gap-3 py-2.5"
            >
              <div>
                <p className="text-[13px] text-fog">
                  {installation.account_login ?? `Installation ${installation.installation_id}`}
                </p>
                <p className="font-mono text-[10.5px] text-ash">
                  id {installation.installation_id} ·{" "}
                  {installation.repository_selection === "all"
                    ? "all repositories"
                    : "selected repositories"}
                </p>
              </div>
              {canManage ? (
                <button
                  type="button"
                  onClick={() => onDisconnect(installation.installation_id)}
                  disabled={pending === installation.installation_id}
                  className="mono-sm text-ash transition-colors hover:text-red-300 disabled:opacity-50"
                >
                  {pending === installation.installation_id ? "Disconnecting…" : "Disconnect"}
                </button>
              ) : null}
            </li>
          ))}
        </ul>
      )}

      <div className="mt-4 flex flex-wrap items-center gap-4">
        {canManage ? (
          connectable ? (
            <a
              href={`/api/integrations/github/install?workspace=${encodeURIComponent(workspaceId)}`}
              className="btn btn-outline h-9 px-3"
            >
              {installations && installations.length > 0
                ? "Add another installation"
                : "Connect GitHub"}
            </a>
          ) : (
            <button
              type="button"
              disabled
              aria-disabled="true"
              title="GitHub App configuration is incomplete on this deployment"
              className="btn btn-outline h-9 cursor-not-allowed px-3 opacity-50"
            >
              Connect GitHub
            </button>
          )
        ) : (
          <p className="font-mono text-[10.5px] text-ash">
            Only owners and admins can connect or disconnect GitHub.
          </p>
        )}
        <p className="font-mono text-[10px] text-ash">
          Read-only · repository contents only · tokens are never sent to the browser.
        </p>
      </div>
    </div>
  );
}
