"use client";

import { deleteProjectAction } from "@/lib/actions";

/**
 * Destructive project action. The server action re-checks the role and the
 * workspace scope; this component only adds the confirmation step so a stray
 * click cannot delete a project.
 */
export function DeleteProjectButton({ projectId }: { projectId: string }) {
  return (
    <form
      action={deleteProjectAction}
      onSubmit={(event) => {
        const confirmed = window.confirm(
          "Delete this project with its sources, assessments, findings and reports? This cannot be undone.",
        );
        if (!confirmed) event.preventDefault();
      }}
    >
      <input type="hidden" name="project_id" value={projectId} />
      <button
        type="submit"
        className="h-9 border border-red-500/30 bg-red-500/10 px-3 font-mono text-[10px] uppercase tracking-[0.14em] text-red-200 transition-colors hover:bg-red-500/20"
      >
        Delete project
      </button>
    </form>
  );
}
