"use client";

import { useCallback, useEffect, useState } from "react";

import { createApiClient, type GitHubInstallation } from "@/lib/api/client";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

const NOTICES: Record<string, string> = {
  connected: "GitHub installation connected. Its repositories can now be assessed from a project.",
  unconfigured:
    "GitHub App credentials are missing on this deployment (GITHUB_APP_ID, GITHUB_PRIVATE_KEY, GITHUB_APP_SLUG, GITHUB_STATE_SECRET).",
  app_unconfigured:
    "The backend refused the installation because it has no GitHub App credentials.",
  state_invalid: "That GitHub return link was invalid or expired. Start the connection again.",
  installation_missing: "GitHub did not return an installation id.",
  backend_unconfigured: "BACKEND_PUBLIC_URL is not configured, so the installation could not be stored.",
  backend_unreachable: "The backend could not be reached while linking the installation.",
  connect_failed: "GitHub refused that installation, or your role does not allow connecting it.",
  forbidden: "Only owners and admins can connect a GitHub installation.",
  workspace_missing: "Choose a workspace before connecting GitHub.",
};

export function GitHubConnection({
  workspaceId,
  canManage,
  notice,
}: {
  workspaceId: string;
  canManage: boolean;
  notice?: string;
}) {
  const [installations, setInstallations] = useState<GitHubInstallation[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState<number | null>(null);

  const api = useCallback(() => createApiClient(getSupabaseBrowserClient()), []);

  const load = useCallback(async () => {
    const response = await api().listGitHubInstallations(workspaceId);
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
  }, [api, workspaceId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function onDisconnect(installationId: number) {
    setPending(installationId);
    const response = await api().disconnectGitHubInstallation(workspaceId, installationId);
    setPending(null);
    if (response.error) {
      setError(response.error.message);
      return;
    }
    await load();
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
          <a
            href={`/api/integrations/github/install?workspace=${encodeURIComponent(workspaceId)}`}
            className="btn btn-outline h-9 px-3"
          >
            {installations && installations.length > 0
              ? "Add another installation"
              : "Connect GitHub"}
          </a>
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
