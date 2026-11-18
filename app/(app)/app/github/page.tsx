import Link from "next/link";

import { EmptyState, PageHeader, Pill, SetupNotice } from "@/components/app/ui";
import { requireSession } from "@/lib/data/context";

export const metadata = { title: "GitHub intelligence" };

type EventRow = {
  id: string;
  project_id: string | null;
  delivery_id: string;
  event: string;
  action: string | null;
  repository: string;
  ref: string | null;
  commit_sha: string | null;
  changed_files: string[] | null;
  impact: {
    impacted_count?: number;
    requires_assessment?: boolean;
    reason?: string;
    impacted_requirements?: Array<{ requirement_key: string; changed_files: string[] }>;
  } | null;
  status: string;
  received_at: string;
  processed_at: string | null;
  projects: { name: string } | { name: string }[] | null;
};

type GitHubStatus = {
  configured?: boolean;
  app_slug?: string | null;
  webhook_secret_configured?: boolean;
  scope?: string;
};

async function probe(): Promise<{ data: GitHubStatus | null; error: string | null }> {
  const origin = (
    process.env.BACKEND_PUBLIC_URL ??
    process.env.NEXT_PUBLIC_BACKEND_URL ??
    ""
  ).replace(/\/+$/, "");
  if (!origin) return { data: null, error: "BACKEND_PUBLIC_URL is not configured." };
  try {
    // This is public capability metadata, not workspace data, so a short-lived
    // cache is safe and stops every visit paying the backend's cold start.
    const response = await fetch(`${origin}/v1/integrations/github`, {
      next: { revalidate: 30 },
      signal: AbortSignal.timeout(2500),
    });
    if (!response.ok) return { data: null, error: `Status endpoint returned ${response.status}.` };
    return { data: (await response.json()) as GitHubStatus, error: null };
  } catch {
    // A slow or unreachable backend degrades to "status unknown" instead of
    // holding the whole page render open.
    return { data: null, error: `Status check timed out or could not reach ${origin}.` };
  }
}

export default async function GitHubIntelligencePage() {
  const { supabase, workspace } = await requireSession();
  if (!workspace) return null;

  const [eventsRes, status] = await Promise.all([
    supabase
      .from("github_change_events")
      .select(
        "id, project_id, delivery_id, event, action, repository, ref, commit_sha, changed_files, impact, status, received_at, processed_at, projects(name)",
      )
      .eq("workspace_id", workspace.id)
      .order("received_at", { ascending: false })
      .limit(30),
    probe(),
  ]);

  if (eventsRes.error) {
    return (
      <div>
        <PageHeader
          eyebrow="GitHub intelligence"
          title="Change-aware assessment"
          description="Repository changes mapped to approved requirements."
        />
        <SetupNotice detail={eventsRes.error.message} />
      </div>
    );
  }

  const events = (eventsRes.data ?? []) as unknown as EventRow[];
  const webhookUrl = (
    process.env.BACKEND_PUBLIC_URL ??
    process.env.NEXT_PUBLIC_BACKEND_URL ??
    ""
  ).replace(/\/+$/, "") + "/v1/integrations/github/webhook";

  return (
    <div>
      <PageHeader
        eyebrow="GitHub intelligence"
        title="Change-aware assessment"
        description="Read-only repository events are verified, stored idempotently and mapped to approved requirements. No event is described as live monitoring until one has actually been received."
        actions={
          <>
            <Link href="/app/settings#github" className="btn btn-primary h-9 px-3">
              Connect GitHub
            </Link>
            <Link href="/app/scans/new" className="btn btn-outline h-9 px-3">
              Start assessment
            </Link>
            <Link href="/app/integrations" className="btn btn-outline h-9 px-3">
              Integrations
            </Link>
          </>
        }
      />

      <div className="mb-6 grid gap-3 sm:grid-cols-3">
        <div className="panel p-4">
          <p className="mono-sm text-ash">GitHub App</p>
          <p className="mt-2 text-[14px] text-fog">
            {status.data?.configured ? "configured" : "not configured"}
          </p>
          <p className="mt-1 font-mono text-[10px] text-ash">
            {status.error ?? status.data?.scope ?? "read-only repository contents"}
          </p>
        </div>
        <div className="panel p-4">
          <p className="mono-sm text-ash">Webhook secret</p>
          <p className="mt-2 text-[14px] text-fog">
            {status.data?.webhook_secret_configured ? "configured" : "not configured"}
          </p>
          <p className="mt-1 font-mono text-[10px] text-ash">
            Unsigned deliveries are refused; nothing is simulated.
          </p>
        </div>
        <div className="panel p-4">
          <p className="mono-sm text-ash">Received events</p>
          <p className="mt-2 text-[14px] text-fog">{events.length}</p>
          <p className="mt-1 font-mono text-[10px] text-ash">stored for this workspace</p>
        </div>
      </div>

      <section className="panel mb-6 p-5">
        <h2 className="mono mb-2 text-ash">Webhook endpoint</h2>
        <p className="font-mono text-[11px] break-all text-muted">{webhookUrl}</p>
        <p className="mt-2 font-mono text-[10px] leading-relaxed text-ash">
          Configure a GitHub App webhook for <strong>push</strong> and{" "}
          <strong>pull_request</strong> with the same secret as{" "}
          <code>GITHUB_WEBHOOK_SECRET</code>. A delivery is stored once and
          reprocessing the same delivery id is refused as a duplicate.
        </p>
      </section>

      {events.length === 0 ? (
        <EmptyState
          title="No repository event has been received"
          body="Configure the webhook and push a commit or open a pull request against a repository linked to a project. Until then, real-time monitoring is not being claimed."
        />
      ) : (
        <ul className="panel divide-y divide-hairline">
          {events.map((event) => {
            const project = Array.isArray(event.projects) ? event.projects[0] : event.projects;
            const impacted = event.impact?.impacted_requirements ?? [];
            return (
              <li key={event.id} className="px-4 py-3">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="text-[13px] text-fog">
                      {event.repository}
                      {event.action ? ` · ${event.event}/${event.action}` : ` · ${event.event}`}
                    </p>
                    <p className="mt-0.5 font-mono text-[10px] text-ash">
                      {project?.name ?? "unmatched project"} ·{" "}
                      {event.commit_sha?.slice(0, 12) ?? event.ref ?? "no ref"} ·{" "}
                      {(event.changed_files ?? []).length} changed file(s) ·{" "}
                      {new Date(event.received_at).toLocaleString()}
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Pill tone={event.status === "processed" ? "live" : "warn"}>
                      {event.status}
                    </Pill>
                    <Pill tone={event.impact?.requires_assessment ? "danger" : "muted"}>
                      {event.impact?.requires_assessment ? "impact" : "no impact"}
                    </Pill>
                  </div>
                </div>
                <p className="mt-1.5 font-mono text-[10px] leading-relaxed text-ash">
                  {event.impact?.reason ?? "No impact analysis was stored."}
                </p>
                {impacted.length > 0 ? (
                  <ul className="mt-1 space-y-0.5 font-mono text-[10px] text-ash">
                    {impacted.map((item) => (
                      <li key={item.requirement_key}>
                        · {item.requirement_key} ← {item.changed_files.join(", ")}
                      </li>
                    ))}
                  </ul>
                ) : null}
                {event.project_id ? (
                  <Link
                    href={`/app/projects/${event.project_id}`}
                    className="mono-sm mt-2 inline-block text-lavender hover:text-fog"
                  >
                    Open project
                  </Link>
                ) : null}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
