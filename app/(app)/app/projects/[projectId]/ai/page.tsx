import Link from "next/link";
import { notFound } from "next/navigation";

import { ProjectQuestionForm } from "@/components/app/ProjectQuestionForm";
import { PageHeader, Pill, SetupNotice } from "@/components/app/ui";
import { requireSession } from "@/lib/data/context";

export const metadata = { title: "Project AI overview" };

type Session = {
  id: string;
  kind: string;
  question: string | null;
  status: string;
  model: string | null;
  labels: string[] | null;
  answer: {
    answer?: string;
    sections?: { plain?: string };
    limitations?: string[];
    finding_refs?: string[];
  } | null;
  created_at: string;
};

export default async function ProjectAiPage({
  params,
}: {
  params: Promise<{ projectId: string }>;
}) {
  const { projectId } = await params;
  const { supabase, workspace } = await requireSession();
  if (!workspace) return null;

  const { data, error } = await supabase
    .from("projects")
    .select("id, name, description")
    .eq("id", projectId)
    .eq("workspace_id", workspace.id)
    .maybeSingle();

  if (error) return <SetupNotice detail={error.message} />;
  if (!data) notFound();

  const project = data as unknown as { id: string; name: string; description: string | null };

  const [{ data: sessionData }, { data: findingData }, { data: proposalData }] = await Promise.all([
    supabase
      .from("ai_reasoning_sessions")
      .select("id, kind, question, status, model, labels, answer, created_at")
      .eq("project_id", project.id)
      .order("created_at", { ascending: false })
      .limit(12),
    supabase
      .from("findings")
      .select("id, title, severity, status")
      .eq("project_id", project.id)
      .order("created_at", { ascending: false })
      .limit(50),
    supabase
      .from("autofix_proposals")
      .select("id, status, finding_id")
      .eq("project_id", project.id)
      .limit(50),
  ]);

  const sessions = (sessionData ?? []) as unknown as Session[];
  const findings = (findingData ?? []) as Array<{ id: string; title: string; severity: string; status: string }>;
  const proposals = (proposalData ?? []) as Array<{ id: string; status: string }>;
  const bySeverity = findings.reduce<Record<string, number>>((acc, row) => {
    acc[row.severity] = (acc[row.severity] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <div>
      <PageHeader
        eyebrow={`${project.name} · AI security overview`}
        title="Ask this project"
        description="Answers are built from stored findings, evidence counts, assessments and AutoFix proposals for this project only. Unsupported claims are labelled rather than asserted."
        actions={
          <>
            <Link href={`/app/projects/${project.id}`} className="btn btn-outline h-9 px-3">
              Project
            </Link>
            <Link href={`/app/graph?projectId=${project.id}`} className="btn btn-outline h-9 px-3">
              Security graph
            </Link>
            <Link href={`/app/autofix?projectId=${project.id}`} className="btn btn-outline h-9 px-3">
              AutoFix history
            </Link>
          </>
        }
      />

      <div className="mb-5 grid gap-2 sm:grid-cols-3">
        <div className="panel p-3">
          <p className="font-mono text-[9.5px] uppercase tracking-[0.14em] text-ash">Findings</p>
          <p className="mt-1 font-display text-[22px] text-fog">{findings.length}</p>
        </div>
        <div className="panel p-3">
          <p className="font-mono text-[9.5px] uppercase tracking-[0.14em] text-ash">By severity</p>
          <p className="mt-1 font-mono text-[11px] text-muted">
            {Object.keys(bySeverity).length === 0
              ? "none stored"
              : Object.entries(bySeverity)
                  .map(([key, value]) => `${key} ${value}`)
                  .join(" · ")}
          </p>
        </div>
        <div className="panel p-3">
          <p className="font-mono text-[9.5px] uppercase tracking-[0.14em] text-ash">AutoFix proposals</p>
          <p className="mt-1 font-display text-[22px] text-fog">{proposals.length}</p>
        </div>
      </div>

      <div className="grid gap-5 lg:grid-cols-[1.2fr_1fr]">
        <section className="panel p-5">
          <ProjectQuestionForm workspaceId={workspace.id} projectId={project.id} />
        </section>

        <section className="panel p-5">
          <h2 className="mono mb-3 text-ash">Stored reasoning history</h2>
          {sessions.length === 0 ? (
            <p className="font-mono text-[11px] leading-relaxed text-ash">
              No reasoning session is stored for this project yet. The first question you ask (or any
              finding analysis) is recorded here with its labels and limitations.
            </p>
          ) : (
            <ul className="space-y-3">
              {sessions.map((session) => (
                <li key={session.id} className="border-l border-violet/30 pl-3">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Pill tone={session.status === "model" ? "live" : "warn"}>{session.status}</Pill>
                    <span className="font-mono text-[9.5px] text-ash">
                      {session.kind}
                      {session.model ? ` · ${session.model}` : " · no model"}
                    </span>
                  </div>
                  {session.question ? (
                    <p className="mt-1 font-mono text-[10.5px] text-lavender">{session.question}</p>
                  ) : null}
                  <p className="mt-1 line-clamp-4 font-mono text-[10px] leading-relaxed text-muted">
                    {session.answer?.answer ?? session.answer?.sections?.plain ?? "No answer stored."}
                  </p>
                  {session.answer?.limitations?.length ? (
                    <p className="mt-1 font-mono text-[9px] text-ash">
                      limitations: {session.answer.limitations.length}
                    </p>
                  ) : null}
                  <p className="mt-1 font-mono text-[9px] text-ash">
                    {new Date(session.created_at).toLocaleString()}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}
