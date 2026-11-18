import { AppShell } from "@/components/app/AppShell";
import { CreateWorkspaceForm } from "@/components/app/CreateWorkspaceForm";
import { requireSession } from "@/lib/data/context";

/**
 * Authenticated console shell. Middleware rejects signed-out visitors before
 * this renders; requireSession() is the second check for direct renders.
 *
 * No `force-dynamic` here on purpose: requireSession() reads cookies() and
 * headers(), which already makes every console route render per request, so the
 * directive added nothing for correctness. It did opt this whole segment out of
 * the router's prefetch path, which is why a sidebar click showed the old page,
 * unchanged, until the server finished. Session and permission checks are
 * unchanged — they run on the render, not at build time.
 */
export default async function AppLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  const { user, memberships, workspace, role } = await requireSession();

  // A signed-in user with no workspace goes straight to workspace creation
  // rather than seeing an empty console.
  const hasWorkspace = memberships.length > 0;

  return (
    <AppShell
      workspaces={memberships.map((m) => ({
        id: m.workspace.id,
        name: m.workspace.name,
        kind: m.workspace.kind,
      }))}
      activeWorkspaceId={workspace?.id ?? null}
      role={role}
      email={user.email ?? "signed in"}
    >
      {hasWorkspace ? children : <NoWorkspace />}
    </AppShell>
  );
}

/**
 * First-run state. The form is rendered here, not behind a link: with no
 * membership every console route is replaced by this panel, so linking to
 * /app/workspaces would land the visitor in the same panel again.
 */
function NoWorkspace() {
  return (
    <div className="panel max-w-2xl p-7">
      <p className="eyebrow-plain mb-2">Step 1 of 3</p>
      <h1 className="display-sub text-fog">Create your first workspace</h1>
      <p className="body-copy mt-2 max-w-xl text-[13.5px]">
        A workspace owns projects, assessments, findings and reports. Personal
        workspaces are for your own code; agency workspaces are for client
        engagements with separate membership. Creating one also makes you its
        owner.
      </p>
      <div className="mt-6 border-t border-hairline pt-6">
        <CreateWorkspaceForm />
      </div>
    </div>
  );
}

export const metadata = { title: "Console" };
