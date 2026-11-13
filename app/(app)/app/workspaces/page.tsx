import Link from "next/link";
import { redirect } from "next/navigation";

import { CreateWorkspaceForm } from "@/components/app/CreateWorkspaceForm";
import { PageHeader, Pill } from "@/components/app/ui";
import { requireSession } from "@/lib/data/context";

export const metadata = { title: "Workspaces" };

export default async function WorkspacesPage() {
  const { memberships, workspace: active } = await requireSession();

  return (
    <div className="max-w-3xl">
      <PageHeader
        eyebrow="Workspaces"
        title="Where assessments live"
        description="Every project, scan, finding and report belongs to exactly one workspace. Row-level security scopes all reads to your membership."
        actions={
          <>
            <a href="#create-workspace" className="btn btn-primary h-9 px-3">
              Create workspace
            </a>
            <Link href="/app/projects" className="btn btn-outline h-9 px-3">
              Projects
            </Link>
          </>
        }
      />

      {memberships.length > 0 ? (
        <section className="mb-8">
          <h2 className="mono mb-3 text-ash">Your memberships</h2>
          <ul className="panel divide-y divide-hairline">
            {memberships.map(({ workspace, role }) => (
              <li
                key={workspace.id}
                className="flex items-center justify-between gap-3 px-4 py-3"
              >
                <div className="min-w-0">
                  <p className="flex items-center gap-2 text-[14px] text-fog">
                    <Link
                      href={`/app/workspaces/${workspace.id}`}
                      className="truncate hover:text-lavender"
                    >
                      {workspace.name}
                    </Link>
                    {active?.id === workspace.id ? <Pill tone="live">active</Pill> : null}
                  </p>
                  <p className="font-mono text-[10.5px] text-ash">
                    {workspace.kind} · {workspace.slug}
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-3">
                  <span className="chip chip-dev">{role}</span>
                  <Link
                    href={`/app/workspaces/${workspace.id}`}
                    className="mono-sm text-lavender hover:text-fog"
                  >
                    Open
                  </Link>
                </div>
              </li>
            ))}
          </ul>
          <p className="mt-3 font-mono text-[10.5px] text-ash">
            Switch the active workspace from the selector in the sidebar.
          </p>
        </section>
      ) : null}

      <section id="create-workspace" className="panel scroll-mt-24 p-6">
        <h2 className="display-sub mb-1 text-fog">
          {memberships.length > 0 ? "Create another workspace" : "Create your first workspace"}
        </h2>
        <p className="body-copy mb-5 text-[13px]">
          Use an agency workspace per client when reports must not share membership
          with your own projects.
        </p>
        <CreateWorkspaceForm />
      </section>

      <p className="mt-6 font-mono text-[10.5px] text-ash">
        Need to join an existing workspace?{" "}
        <Link href="/app/settings" className="text-lavender hover:underline">
          Open the invitation link
        </Link>{" "}
        your admin sent you.
      </p>
    </div>
  );
}
