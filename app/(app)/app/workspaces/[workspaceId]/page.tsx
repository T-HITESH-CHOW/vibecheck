import Link from "next/link";
import { notFound } from "next/navigation";

import {
  DataTable,
  EmptyState,
  PageHeader,
  Pill,
  SetupNotice,
  Td,
  Th,
} from "@/components/app/ui";
import { can, requireSession } from "@/lib/data/context";

export const metadata = { title: "Workspace" };

type Member = { id: string; email: string | null; role: string; user_id: string };

export default async function WorkspaceDetailPage({
  params,
}: {
  params: Promise<{ workspaceId: string }>;
}) {
  const { workspaceId } = await params;
  const { supabase, memberships, workspace: active, role } = await requireSession();

  const membership = memberships.find((m) => m.workspace.id === workspaceId);
  if (!membership) notFound();

  const workspace = membership.workspace;
  const isActive = active?.id === workspace.id;

  const [projectsRes, membersRes, scansRes] = await Promise.all([
    supabase
      .from("projects")
      .select("id, name, project_type, website_url, created_at")
      .eq("workspace_id", workspace.id)
      .order("created_at", { ascending: false }),
    supabase
      .from("workspace_members")
      .select("id, email, role, user_id")
      .eq("workspace_id", workspace.id)
      .order("created_at", { ascending: true }),
    supabase
      .from("scans")
      .select("id", { count: "exact", head: true })
      .eq("workspace_id", workspace.id),
  ]);

  const projects = (projectsRes.data ?? []) as unknown as Array<{
    id: string;
    name: string;
    project_type: string;
    website_url: string | null;
    created_at: string;
  }>;
  const members = (membersRes.data ?? []) as unknown as Member[];

  return (
    <div>
      <PageHeader
        eyebrow={`${workspace.kind} workspace${isActive ? " · active" : ""}`}
        title={workspace.name}
        description={`Slug ${workspace.slug}. Your role here is ${membership.role}. Projects, assessments, findings and reports are scoped to this workspace by row-level security.`}
        actions={
          <>
            <Link href="/app/projects/new" className="btn btn-primary h-9 px-3">
              New project
            </Link>
            <Link href="/app/scans/new" className="btn btn-outline h-9 px-3">
              Start assessment
            </Link>
            <Link href="/app/settings" className="btn btn-outline h-9 px-3">
              Settings
            </Link>
          </>
        }
      />

      {projectsRes.error ? <SetupNotice detail={projectsRes.error.message} /> : null}

      <section className="mb-7 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="panel p-4">
          <p className="mono-sm text-ash">Projects</p>
          <p className="mt-2 font-display text-[26px] leading-none text-fog">
            {projects.length}
          </p>
        </div>
        <div className="panel p-4">
          <p className="mono-sm text-ash">Assessments</p>
          <p className="mt-2 font-display text-[26px] leading-none text-fog">
            {scansRes.count ?? 0}
          </p>
        </div>
        <div className="panel p-4">
          <p className="mono-sm text-ash">Members</p>
          <p className="mt-2 font-display text-[26px] leading-none text-fog">
            {members.length}
          </p>
        </div>
        <div className="panel p-4">
          <p className="mono-sm text-ash">Your role</p>
          <p className="mt-2 font-display text-[20px] leading-none text-lavender">
            {membership.role}
          </p>
        </div>
      </section>

      <section className="mb-7">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="mono text-ash">Projects</h2>
          {can(membership.role, "developer") ? (
            <Link href="/app/projects/new" className="mono-sm text-lavender hover:text-fog">
              New project
            </Link>
          ) : null}
        </div>
        {projects.length === 0 ? (
          <EmptyState
            title="No project in this workspace"
            body="A project groups one application's sources, assessments, findings and reports."
            action={
              <Link href="/app/projects/new" className="btn btn-outline h-9 px-3">
                Create a project
              </Link>
            }
          />
        ) : (
          <DataTable
            head={
              <>
                <Th>Project</Th>
                <Th>Type</Th>
                <Th>Website</Th>
                <Th>Created</Th>
                <Th />
              </>
            }
          >
            {projects.map((project) => (
              <tr key={project.id} className="hover:bg-white/[0.02]">
                <Td>
                  <Link
                    href={`/app/projects/${project.id}`}
                    className="text-[13.5px] text-fog hover:text-lavender"
                  >
                    {project.name}
                  </Link>
                </Td>
                <Td>
                  <Pill>{project.project_type.replace(/_/g, " ")}</Pill>
                </Td>
                <Td>
                  <span className="font-mono text-[10.5px] text-ash">
                    {project.website_url ?? "—"}
                  </span>
                </Td>
                <Td>
                  <span className="font-mono text-[10.5px]">
                    {new Date(project.created_at).toLocaleDateString()}
                  </span>
                </Td>
                <Td className="text-right">
                  <Link
                    href={`/app/projects/${project.id}`}
                    className="mono-sm text-lavender hover:text-fog"
                  >
                    Open
                  </Link>
                </Td>
              </tr>
            ))}
          </DataTable>
        )}
      </section>

      <section>
        <h2 className="mono mb-3 text-ash">Members</h2>
        {membersRes.error ? (
          <SetupNotice detail={membersRes.error.message} />
        ) : (
          <div className="panel divide-y divide-hairline">
            {members.map((member) => (
              <div
                key={member.id}
                className="flex items-center justify-between gap-3 px-4 py-2.5"
              >
                <span className="min-w-0 truncate text-[13px] text-fog">
                  {member.email ?? member.user_id.slice(0, 8)}
                </span>
                <span className="chip chip-dev">{member.role}</span>
              </div>
            ))}
          </div>
        )}
        <p className="mt-3 font-mono text-[10.5px] text-ash">
          Role changes, invitations and removal live in{" "}
          <Link href="/app/settings" className="text-lavender hover:underline">
            workspace settings
          </Link>
          . Only owners and admins can manage membership.
        </p>
      </section>

      {active?.id !== workspace.id ? (
        <p className="mt-6 font-mono text-[10.5px] text-ash">
          This is not your active workspace. Use the selector in the sidebar to switch
          before starting work. Current role here: {role ?? membership.role}.
        </p>
      ) : null}
    </div>
  );
}
