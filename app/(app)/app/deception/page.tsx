import { DeceptionPanel } from "@/components/deception/DeceptionPanel";
import { PageHeader, SetupNotice } from "@/components/app/ui";
import { can, requireSession } from "@/lib/data/context";

export const metadata = { title: "AI deception security" };

export default async function DeceptionPage() {
  const { supabase, workspace, role } = await requireSession();
  if (!workspace) return null;

  const { data, error } = await supabase
    .from("projects")
    .select("id, name")
    .eq("workspace_id", workspace.id)
    .order("name");

  const projects = (data ?? []) as Array<{ id: string; name: string }>;

  return (
    <div className="max-w-5xl space-y-6">
      <PageHeader
        eyebrow="AI deception security"
        title="Honeypots, decoys and the coverage behind them"
        description="Review the deception deployment your workspace is authorised to assess: whether each decoy is monitored, whether those controls have evidence behind them, and where detection coverage is only asserted. Deterministic checks follow from the configuration you supply; AI analysis explains and prioritises them and is labelled as a hypothesis."
      />

      {error ? <SetupNotice detail={error.message} /> : null}

      <DeceptionPanel
        workspaceId={workspace.id}
        projects={projects}
        canWrite={can(role, "developer")}
      />
    </div>
  );
}
