import { CreateWorkspaceForm } from "@/components/app/CreateWorkspaceForm";
import { NewProjectForm } from "@/components/app/NewProjectForm";
import { PageHeader } from "@/components/app/ui";
import { requireSession } from "@/lib/data/context";

export const metadata = { title: "New project" };

export default async function NewProjectPage() {
  const { workspace, role, memberships } = await requireSession();

  /**
   * No workspace yet: render the creation form here rather than linking to
   * /app/workspaces, which the layout replaces with the first-run panel when the
   * account has no membership. A link there is a loop, not a next step.
   */
  if (!workspace) {
    return (
      <div className="max-w-2xl">
        <PageHeader
          eyebrow="Step 1 of 3"
          title="Create a workspace first"
          description="Projects belong to a workspace, and a workspace needs an owner. Creating one takes a name and a type; you become its owner and it becomes active immediately."
        />
        <div className="panel p-6">
          <CreateWorkspaceForm />
        </div>
      </div>
    );
  }

  return (
    <div className="max-w-2xl">
      <PageHeader
        eyebrow={`${workspace.name} · ${role ?? "member"}`}
        title="New project"
        description="Two steps: name the project, then attach the source that will actually be assessed. Nothing is queued until you submit a target."
      />
      <div className="panel p-6">
        <NewProjectForm
          workspaces={memberships.map((membership) => ({
            id: membership.workspace.id,
            name: membership.workspace.name,
            kind: membership.workspace.kind,
          }))}
          activeWorkspaceId={workspace.id}
        />
      </div>
    </div>
  );
}
