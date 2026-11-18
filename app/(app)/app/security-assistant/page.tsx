import { SecurityAssessmentPanel } from "@/components/assistant/SecurityAssessmentPanel";
import { PageHeader, SetupNotice } from "@/components/app/ui";
import { can, requireSession } from "@/lib/data/context";

export const metadata = { title: "AI security assessment" };

export default async function SecurityAssistantPage() {
  const { supabase, workspace, role } = await requireSession();
  if (!workspace) return null;

  const [projectRes, sourceRes] = await Promise.all([
    supabase
      .from("projects")
      .select("id, name")
      .eq("workspace_id", workspace.id)
      .order("name"),
    supabase
      .from("project_sources")
      .select("id, project_id, label, kind, created_at")
      .eq("workspace_id", workspace.id)
      .order("created_at", { ascending: false })
      .limit(100),
  ]);

  const projects = (projectRes.data ?? []) as Array<{ id: string; name: string }>;
  const sources = ((sourceRes.data ?? []) as Array<{
    id: string;
    project_id: string;
    label: string | null;
    kind: string;
    created_at: string;
  }>).map((row) => ({
    id: row.id,
    project_id: row.project_id,
    label: `${row.label ?? row.kind} · ${new Date(row.created_at).toLocaleDateString()}`,
  }));

  return (
    <div className="max-w-6xl space-y-6">
      <PageHeader
        eyebrow="AI security assessment"
        title="Application security review"
        description="Plan and run an authorised review of a stored source snapshot: architecture profile, authentication and authorisation design questions, API surface review, business-logic questions, correlated scanner evidence, and — only with human approval — non-destructive validation. AI output is always a hypothesis until evidence backs it."
      />

      {projectRes.error || sourceRes.error ? (
        <SetupNotice
          detail={
            projectRes.error?.message ??
            sourceRes.error?.message ??
            "Could not read projects for this workspace."
          }
        />
      ) : null}

      <SecurityAssessmentPanel
        workspaceId={workspace.id}
        projects={projects}
        sources={sources}
        canWrite={can(role, "developer")}
      />
    </div>
  );
}
