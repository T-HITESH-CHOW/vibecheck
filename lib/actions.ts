"use server";

import { revalidatePath } from "next/cache";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { z } from "zod";

import {
  ROLE_RANK,
  WORKSPACE_COOKIE,
  requireSession,
  requireRole,
  can,
  type Role,
} from "@/lib/data/context";
import { getSupabaseServerClient } from "@/lib/supabase/server";

const slugify = (value: string) =>
  value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48) || "workspace";

export type ActionResult = {
  ok: boolean;
  message?: string;
  /** Set by createProjectAction so the client can continue to the source step. */
  projectId?: string;
  workspaceId?: string;
};

/* ------------------------------------------------------------------ auth */

export async function signOutAction() {
  const supabase = await getSupabaseServerClient();
  await supabase.auth.signOut();
  const store = await cookies();
  store.delete(WORKSPACE_COOKIE);
  redirect("/login");
}

/* ------------------------------------------------------------ workspaces */

const workspaceSchema = z.object({
  name: z.string().trim().min(2).max(80),
  kind: z.enum(["personal", "agency"]),
  description: z.string().trim().max(500).optional().default(""),
});

export async function createWorkspaceAction(
  _prev: ActionResult | null,
  formData: FormData,
): Promise<ActionResult> {
  const parsed = workspaceSchema.safeParse({
    name: formData.get("name"),
    kind: formData.get("kind") ?? "personal",
    description: formData.get("description") ?? "",
  });
  if (!parsed.success) {
    return { ok: false, message: "Give the workspace a name (2–80 characters)." };
  }

  const { supabase, memberships } = await requireSession();

  // A retried submit (double click, refreshed POST) must not create a second
  // workspace with the same name for the same owner.
  const existing = memberships.find(
    (membership) =>
      membership.workspace.name.trim().toLowerCase() ===
      parsed.data.name.trim().toLowerCase(),
  );
  if (existing) {
    const store = await cookies();
    store.set(WORKSPACE_COOKIE, existing.workspace.id, {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      path: "/",
      maxAge: 60 * 60 * 24 * 365,
    });
    revalidatePath("/app", "layout");
    redirect("/app/projects");
  }

  // create_workspace() inserts the workspace and the owner membership in one
  // transaction under security definer rights, so a half-created workspace is
  // impossible.
  const { data, error } = await supabase.rpc("create_workspace", {
    p_name: parsed.data.name,
    p_kind: parsed.data.kind,
    p_slug: slugify(parsed.data.name),
    p_description: parsed.data.description || null,
  });

  if (error) {
    return { ok: false, message: error.message };
  }

  const workspaceId =
    typeof data === "string"
      ? data
      : (data as { id?: string } | null)?.id ?? null;

  if (!workspaceId) {
    return { ok: false, message: "Workspace was created but no id was returned." };
  }

  const store = await cookies();
  store.set(WORKSPACE_COOKIE, workspaceId, {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    path: "/",
    maxAge: 60 * 60 * 24 * 365,
  });

  revalidatePath("/app", "layout");
  // Land on projects so the next step (New project) is the first thing offered.
  redirect("/app/projects");
}

export async function switchWorkspaceAction(formData: FormData): Promise<void> {
  const workspaceId = String(formData.get("workspace_id") ?? "");
  const { memberships } = await requireSession();

  if (!memberships.some((m) => m.workspace.id === workspaceId)) {
    return;
  }

  const store = await cookies();
  store.set(WORKSPACE_COOKIE, workspaceId, {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    path: "/",
    maxAge: 60 * 60 * 24 * 365,
  });

  revalidatePath("/app", "layout");
}

/* -------------------------------------------------------------- projects */

const projectSchema = z.object({
  workspace_id: z.string().uuid().optional(),
  name: z.string().trim().min(2).max(120),
  description: z.string().trim().max(2000).optional().default(""),
  project_type: z
    .enum(["web_app", "api", "full_stack", "static_site", "mobile_backend"])
    .default("web_app"),
  website_url: z
    .union([z.string().url(), z.literal("")])
    .optional()
    .default(""),
  repository_url: z
    .union([z.string().url(), z.literal("")])
    .optional()
    .default(""),
});

export async function createProjectAction(
  _prev: ActionResult | null,
  formData: FormData,
): Promise<ActionResult> {
  const parsed = projectSchema.safeParse({
    workspace_id: (formData.get("workspace_id") as string) || undefined,
    name: formData.get("name"),
    description: formData.get("description") ?? "",
    project_type: formData.get("project_type") ?? "web_app",
    website_url: formData.get("website_url") ?? "",
    repository_url: formData.get("repository_url") ?? "",
  });

  if (!parsed.success) {
    return {
      ok: false,
      message: "Check the project name and that any URLs start with https://.",
    };
  }

  const { supabase, workspace, role, memberships, user } = await requireSession();
  if (!workspace) return { ok: false, message: "Create a workspace first." };

  // A project can be created into any workspace the caller belongs to, not just
  // the one currently active. Membership is checked against the session, so a
  // forged id cannot place a project in someone else's workspace.
  const target = parsed.data.workspace_id
    ? memberships.find((m) => m.workspace.id === parsed.data.workspace_id)
    : null;
  const targetWorkspace = target?.workspace ?? workspace;
  const targetRole = target?.role ?? role;

  if (!can(targetRole, "developer")) {
    return { ok: false, message: "Viewers cannot create projects." };
  }

  const { data, error } = await supabase
    .from("projects")
    .insert({
      workspace_id: targetWorkspace.id,
      name: parsed.data.name,
      description: parsed.data.description || null,
      project_type: parsed.data.project_type,
      website_url: parsed.data.website_url || null,
      repository_url: parsed.data.repository_url || null,
      created_by: user.id,
    })
    .select("id")
    .single();

  if (error) return { ok: false, message: error.message };

  // Make the workspace that owns the new project the active one, so the source
  // forms and the rest of the console stay in the same context.
  if (targetWorkspace.id !== workspace.id) {
    const store = await cookies();
    store.set(WORKSPACE_COOKIE, targetWorkspace.id, {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      path: "/",
      maxAge: 60 * 60 * 24 * 365,
    });
  }

  revalidatePath("/app/projects");
  revalidatePath("/app", "layout");

  return {
    ok: true,
    projectId: (data as { id: string }).id,
    workspaceId: targetWorkspace.id,
  };
}

export async function deleteProjectAction(formData: FormData): Promise<void> {
  const projectId = String(formData.get("project_id") ?? "");
  const { supabase, workspace, role } = await requireSession();
  if (!workspace) return;
  requireRole(role, "admin");

  await supabase
    .from("projects")
    .delete()
    .eq("id", projectId)
    .eq("workspace_id", workspace.id);

  revalidatePath("/app/projects");
  redirect("/app/projects");
}

/* --------------------------------------------------------- verification */

/**
 * Asks the backend to re-test one finding against the latest stored source.
 * The backend re-checks workspace membership before creating the run.
 */
export async function requestVerificationAction(
  formData: FormData,
): Promise<void> {
  const findingId = String(formData.get("finding_id") ?? "");
  const { supabase, workspace } = await requireSession();
  if (!workspace) return;

  const { data: source } = await supabase
    .from("project_sources")
    .select("id")
    .eq("workspace_id", workspace.id)
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle();

  const sourceId = (source as { id?: string } | null)?.id;
  if (!sourceId) return;

  const backend = (
    process.env.BACKEND_PUBLIC_URL ??
    process.env.NEXT_PUBLIC_BACKEND_URL ??
    ""
  ).replace(/\/+$/, "");
  if (!backend) return;

  const { data: session } = await supabase.auth.getSession();
  const token = session.session?.access_token;
  if (!token) return;

  try {
    // Bounded: a stalled backend must not hold the whole server action open.
    // The page revalidates either way, so the stored state stays authoritative.
    await fetch(`${backend}/v1/findings/${encodeURIComponent(findingId)}/verify`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ source_id: sourceId }),
      cache: "no-store",
      signal:
        typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
          ? AbortSignal.timeout(30_000)
          : undefined,
    });
  } catch {
    // A timeout or transport failure leaves the finding unchanged; the
    // revalidation below shows the real stored state instead of a fake success.
  }

  revalidatePath(`/app/findings/${findingId}`);
}


const inviteSchema = z.object({
  email: z.string().trim().email(),
  role: z.enum(["admin", "analyst", "developer", "viewer"]),
});

export async function inviteMemberAction(
  _prev: ActionResult | null,
  formData: FormData,
): Promise<ActionResult> {
  const parsed = inviteSchema.safeParse({
    email: formData.get("email"),
    role: formData.get("role") ?? "viewer",
  });
  if (!parsed.success) {
    return { ok: false, message: "Enter a valid email address." };
  }

  const { supabase, workspace, role } = await requireSession();
  if (!workspace) return { ok: false, message: "Create a workspace first." };
  if (!can(role, "admin")) {
    return { ok: false, message: "Only owners and admins can invite members." };
  }

  const { data, error } = await supabase.rpc("create_workspace_invitation", {
    p_workspace: workspace.id,
    p_email: parsed.data.email,
    p_role: parsed.data.role,
  });

  if (error) return { ok: false, message: error.message };

  const token = (data as { token?: string } | null)?.token;
  revalidatePath("/app/settings");
  return {
    ok: true,
    message: token
      ? `Invite link: /invite/${token} — copy it and send it to ${parsed.data.email}.`
      : "Invitation created.",
  };
}

export async function updateMemberRoleAction(
  formData: FormData,
): Promise<void> {
  const memberId = String(formData.get("member_id") ?? "");
  const role = String(formData.get("role") ?? "") as Role;
  if (!(role in ROLE_RANK)) return;

  const { supabase, role: actorRole } = await requireSession();
  requireRole(actorRole, "admin");

  await supabase
    .from("workspace_members")
    .update({ role })
    .eq("id", memberId);

  revalidatePath("/app/settings");
}

export async function removeMemberAction(formData: FormData): Promise<void> {
  const memberId = String(formData.get("member_id") ?? "");
  const { supabase, role } = await requireSession();
  requireRole(role, "admin");

  await supabase.from("workspace_members").delete().eq("id", memberId);
  revalidatePath("/app/settings");
}
