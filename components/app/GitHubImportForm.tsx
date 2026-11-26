"use client";

import { useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";

import {
  DEFAULT_SELECTION,
  ScanSelectionFields,
  toScanSelection,
  type ScanSelectionState,
} from "@/components/app/ScanSelectionFields";
import {
  createApiClient,
  type GitHubBranch,
  type GitHubCommit,
  newRequestId,
  type GitHubRepository,
  type ScanRecord,
} from "@/lib/api/client";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

const REPOSITORY = /^[A-Za-z0-9._-]+$/;

/**
 * Read-only repository import through the GitHub App.
 *
 * The repositories, branches and commits come from the workspace's own
 * installations, so a customer picks instead of typing a name from memory. When
 * the App is not configured the backend answers 503 and the form falls back to
 * manual entry — it never pretends an import happened.
 */
export function GitHubImportForm({
  workspaceId,
  projectId,
}: {
  workspaceId: string;
  projectId: string;
}) {
  const router = useRouter();
  const [manual, setManual] = useState(false);
  const [repositories, setRepositories] = useState<GitHubRepository[] | null>(null);
  const [listing, setListing] = useState(true);
  const [listNote, setListNote] = useState<string | null>(null);

  const [selectedRepo, setSelectedRepo] = useState("");
  const [branches, setBranches] = useState<GitHubBranch[]>([]);
  const [branch, setBranch] = useState("");
  const [commits, setCommits] = useState<GitHubCommit[]>([]);
  const [commitSha, setCommitSha] = useState("");
  const [branchLoading, setBranchLoading] = useState(false);

  const [manualRepository, setManualRepository] = useState("");
  const [manualRef, setManualRef] = useState("");

  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [scan, setScan] = useState<ScanRecord | null>(null);
  const [selection, setSelection] = useState<ScanSelectionState>(DEFAULT_SELECTION);

  const api = useCallback(
    () => createApiClient(getSupabaseBrowserClient()),
    [],
  );

  // Repositories the workspace's installations can read.
  useEffect(() => {
    let active = true;
    void (async () => {
      const response = await api().listGitHubRepositories(workspaceId);
      if (!active) return;
      setListing(false);

      if (response.error) {
        setManual(true);
        setListNote(
          response.error.kind === "unavailable" || response.error.kind === "not_configured"
            ? "No GitHub App installation is connected to this workspace yet, so enter the repository manually or connect it in Settings."
            : response.error.message,
        );
        return;
      }

      setRepositories(response.data.repositories);
      if (response.data.repositories.length === 0) {
        setManual(true);
        setListNote(
          "The GitHub App is installed but exposes no repository to this workspace. Add repositories to the installation, or enter one manually.",
        );
      }
      if (response.data.problems.length > 0) {
        setListNote(
          `${response.data.problems.length} installation(s) could not be read; reconnect them in Settings.`,
        );
      }
    })();
    return () => {
      active = false;
    };
  }, [api, workspaceId]);

  // Branches and recent commits for the picked repository.
  useEffect(() => {
    if (!selectedRepo) {
      setBranches([]);
      setCommits([]);
      setBranch("");
      setCommitSha("");
      return;
    }

    const [owner, repo] = selectedRepo.split("/");
    if (!owner || !repo) return;

    let active = true;
    setBranchLoading(true);
    setError(null);
    void (async () => {
      const response = await api().listGitHubBranches(workspaceId, owner, repo);
      if (!active) return;
      setBranchLoading(false);

      if (response.error) {
        setError(response.error.message);
        setBranches([]);
        return;
      }

      const found = response.data.branches;
      setBranches(found);
      const preferred =
        found.find((row) => row.name === branch)?.name ??
        found.find((row) => row.name === "main")?.name ??
        found[0]?.name ??
        "";
      setBranch(preferred);
    })();
    return () => {
      active = false;
    };
    // `branch` is intentionally not a dependency: this effect reacts to a new repo.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api, selectedRepo, workspaceId]);

  useEffect(() => {
    if (!selectedRepo || !branch) {
      setCommits([]);
      setCommitSha("");
      return;
    }

    const [owner, repo] = selectedRepo.split("/");
    if (!owner || !repo) return;

    let active = true;
    void (async () => {
      const response = await api().listGitHubCommits(workspaceId, owner, repo, branch);
      if (!active) return;
      if (response.error) {
        // A missing commit list must not block importing the branch head.
        setCommits([]);
        setCommitSha("");
        return;
      }
      setCommits(response.data.commits);
      setCommitSha(response.data.commits[0]?.sha ?? "");
    })();
    return () => {
      active = false;
    };
  }, [api, branch, selectedRepo, workspaceId]);

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();

    const source = manual ? manualRepository : selectedRepo;
    const [owner, repo] = source.split("/");
    if (!owner || !repo || !REPOSITORY.test(owner) || !REPOSITORY.test(repo)) {
      setError("Choose a repository, or use the owner/name form (for example acme/widgets).");
      return;
    }

    const refValue = manual
      ? manualRef.trim() || undefined
      : commitSha || branch || undefined;

    setError(null);
    setScan(null);
    setPending(true);

    const response = await api().importGitHubRepository(
      workspaceId,
      projectId,
      owner,
      repo,
      refValue,
      { ...toScanSelection(selection), request_id: newRequestId() },
    );
    setPending(false);

    if (response.error) {
      setError(response.error.message);
      return;
    }

    setScan(response.data.scan);
    router.refresh();
  }

  const configured = repositories !== null && repositories.length > 0;

  return (
    <div className="panel p-5">
      <h3 className="display-sub mb-1 text-fog">GitHub import</h3>
      <p className="body-copy mb-4 text-[13px]">
        Read-only archive of one repository, then a normal assessment run. The
        repository, branch and commit come from the workspace&apos;s own GitHub App
        installation; without one the backend refuses rather than guessing.
      </p>

      <form onSubmit={onSubmit} className="space-y-3">
        {error ? (
          <p
            role="alert"
            className="border border-red-500/30 bg-red-500/10 px-3 py-2 font-mono text-[11px] text-red-200"
          >
            {error}
          </p>
        ) : null}

        {listNote ? (
          <p className="border border-lavender/25 bg-violet/10 px-3 py-2 font-mono text-[11px] leading-relaxed text-lavender">
            {listNote}
          </p>
        ) : null}

        {listing ? (
          <p className="font-mono text-[11px] text-ash">Loading repositories…</p>
        ) : null}

        {configured && !manual ? (
          <>
            <label className="block">
              <span className="mono-sm text-ash">Repository</span>
              <select
                value={selectedRepo}
                onChange={(event) => setSelectedRepo(event.target.value)}
                className="mt-1 block h-10 w-full border border-hairline bg-void px-3 font-mono text-[12px] text-fog outline-none focus:border-violet-bright/60"
              >
                <option value="">Choose a repository…</option>
                {repositories.map((repo) => (
                  <option key={`${repo.installation_id}-${repo.full_name}`} value={repo.full_name}>
                    {repo.full_name}
                    {repo.private ? " · private" : ""}
                  </option>
                ))}
              </select>
            </label>

            {selectedRepo ? (
              <label className="block">
                <span className="mono-sm text-ash">
                  Branch {branchLoading ? "· loading…" : ""}
                </span>
                <select
                  value={branch}
                  onChange={(event) => setBranch(event.target.value)}
                  disabled={branchLoading || branches.length === 0}
                  className="mt-1 block h-10 w-full border border-hairline bg-void px-3 font-mono text-[12px] text-fog outline-none disabled:opacity-60 focus:border-violet-bright/60"
                >
                  {branches.length === 0 ? <option value="">No branch listed</option> : null}
                  {branches.map((row) => (
                    <option key={row.name} value={row.name}>
                      {row.name}
                      {row.protected ? " · protected" : ""}
                    </option>
                  ))}
                </select>
              </label>
            ) : null}

            {selectedRepo && commits.length > 0 ? (
              <label className="block">
                <span className="mono-sm text-ash">Commit</span>
                <select
                  value={commitSha}
                  onChange={(event) => setCommitSha(event.target.value)}
                  className="mt-1 block h-10 w-full border border-hairline bg-void px-3 font-mono text-[12px] text-fog outline-none focus:border-violet-bright/60"
                >
                  {commits.map((commit) => (
                    <option key={commit.sha} value={commit.sha}>
                      {commit.sha.slice(0, 7)} · {commit.message.slice(0, 60)}
                    </option>
                  ))}
                </select>
                <span className="mt-1 block font-mono text-[10px] text-ash">
                  The assessment is pinned to this commit SHA.
                </span>
              </label>
            ) : null}

            <button
              type="button"
              onClick={() => setManual(true)}
              className="mono-sm text-ash underline-offset-2 hover:text-fog hover:underline"
            >
              Enter owner/name manually instead
            </button>
          </>
        ) : (
          <>
            <label className="block">
              <span className="mono-sm text-ash">Repository</span>
              <input
                value={manualRepository}
                onChange={(event) => setManualRepository(event.target.value)}
                placeholder="owner/name"
                className="mt-1 block h-10 w-full border border-hairline bg-void px-3 font-mono text-[12px] text-fog outline-none focus:border-violet-bright/60"
              />
            </label>

            <label className="block">
              <span className="mono-sm text-ash">Ref (optional)</span>
              <input
                value={manualRef}
                onChange={(event) => setManualRef(event.target.value)}
                placeholder="main"
                className="mt-1 block h-10 w-full border border-hairline bg-void px-3 font-mono text-[12px] text-fog outline-none focus:border-violet-bright/60"
              />
            </label>

            {configured ? (
              <button
                type="button"
                onClick={() => setManual(false)}
                className="mono-sm text-ash underline-offset-2 hover:text-fog hover:underline"
              >
                Choose from connected repositories
              </button>
            ) : null}
          </>
        )}

        <ScanSelectionFields
          value={selection}
          onChange={setSelection}
          disabled={pending}
        />

        <button
          type="submit"
          disabled={pending || (configured && !manual && !selectedRepo)}
          className="btn btn-outline h-9 px-3 disabled:opacity-50"
        >
          {pending ? "Importing…" : "Import repository"}
        </button>
      </form>

      {scan ? (
        <p className="mt-4 font-mono text-[11px] text-muted">
          Queued scan {scan.id.slice(0, 8)} for the imported archive.
        </p>
      ) : null}
    </div>
  );
}
