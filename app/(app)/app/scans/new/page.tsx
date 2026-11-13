import Link from "next/link";

import { EmptyState, PageHeader, SetupNotice } from "@/components/app/ui";
import { StartScanPanel } from "@/components/scan/StartScanPanel";
import { can, requireSession } from "@/lib/data/context";

export const metadata = { title: "New assessment" };

export default async function NewScanPage() {
  const { supabase, workspace, role } = await requireSession();
  if (!workspace) return null;

  const { data, error } = await supabase
    .from("projects")
    .select("id, name, website_url")
    .eq("workspace_id", workspace.id)
    .order("name", { ascending: true });

  const projects = (data ?? []) as unknown as Array<{
    id: string;
    name: string;
    website_url: string | null;
  }>;

  return (
    <div className="max-w-3xl">
      <PageHeader
        eyebrow="Assessments"
        title="Start an assessment"
        description="Pick the project, then the source you are authorised to assess: a live URL, a ZIP archive of the source tree, or a GitHub repository through the workspace's installation."
        actions={
          <Link href="/app/scans" className="btn btn-outline h-9 px-3">
            Assessment history
          </Link>
        }
      />

      {error ? <SetupNotice detail={error.message} /> : null}

      {!error && projects.length === 0 ? (
        <EmptyState
          title="Create a project first"
          body="Every assessment belongs to a project, because findings, evidence and reports are scoped to it. Creating one takes a name and a type."
          action={
            <Link href="/app/projects/new" className="btn btn-primary h-9 px-3">
              New project
            </Link>
          }
        />
      ) : null}

      {!error && projects.length > 0 ? (
        can(role, "developer") ? (
          <StartScanPanel workspaceId={workspace.id} projects={projects} />
        ) : (
          <div className="panel p-5">
            <p className="mono-sm text-ash">Read-only role</p>
            <p className="body-copy mt-2 text-[13px]">
              Your role can read assessments but not start them. Ask an owner,
              admin, analyst or developer in this workspace for access.
            </p>
          </div>
        )
      ) : null}
    </div>
  );
}
