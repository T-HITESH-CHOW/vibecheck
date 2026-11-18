import "server-only";

import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";
import { cache } from "react";
import type { SupabaseClient } from "@supabase/supabase-js";

import { USER_EMAIL_HEADER, USER_ID_HEADER } from "@/lib/auth/headers";
import { getSupabaseServerClient, getUser } from "@/lib/supabase/server";

/** The fields of the signed-in user the console actually reads. */
export type SessionUser = { id: string; email: string | null };

export const WORKSPACE_COOKIE = "vc_ws";

export type Role = "owner" | "admin" | "analyst" | "developer" | "viewer";

export const ROLE_RANK: Record<Role, number> = {
  owner: 50,
  admin: 40,
  analyst: 30,
  developer: 20,
  viewer: 10,
};

export type Workspace = {
  id: string;
  name: string;
  slug: string;
  kind: "personal" | "agency";
  created_at: string;
};

export type WorkspaceMembership = {
  workspace: Workspace;
  role: Role;
};

export type SessionContext = {
  user: SessionUser;
  supabase: SupabaseClient;
  memberships: WorkspaceMembership[];
  workspace: Workspace | null;
  role: Role | null;
};

/**
 * The signed-in user, preferring the identity middleware already verified.
 *
 * Middleware calls `auth.getUser()` (a network round trip) on every console
 * request; repeating it in the layout and again in the page tripled that cost.
 * The header is only trusted because middleware strips it from the inbound
 * request before writing its own. Pages rendered outside middleware (tests,
 * first render) fall back to the real call.
 */
async function sessionUser(): Promise<SessionUser | null> {
  const requestHeaders = await headers();
  const id = requestHeaders.get(USER_ID_HEADER);
  if (id) {
    const email = requestHeaders.get(USER_EMAIL_HEADER);
    return { id, email: email ? email : null };
  }

  const user = await getUser();
  return user ? { id: user.id, email: user.email ?? null } : null;
}

/**
 * The membership rows for the signed-in user.
 *
 * Cached per request only: the console layout and the page inside it both need
 * the same rows, and querying twice doubled the cost of every navigation. The
 * cache is scoped to the request's React render, so a second request re-reads.
 */
const loadMemberships = cache(async () => {
  const supabase = await getSupabaseServerClient();
  return supabase
    .from("workspace_members")
    .select("role, workspaces(id, name, slug, kind, created_at)")
    .order("created_at", { ascending: true });
});

/**
 * Reads the signed-in user and their workspaces.
 *
 * Every query runs with the user's cookie session, so row-level security is
 * the enforcement point, not this function. Redirects to /login when there is
 * no session.
 *
 * Cached per request: the console layout and the page it renders both call
 * this, and without the cache the workspace membership query ran twice on
 * every navigation.
 */
export async function requireSession(): Promise<SessionContext> {
  const user = await sessionUser();
  if (!user) redirect("/login");

  const supabase = await getSupabaseServerClient();
  const { data, error } = await loadMemberships();

  if (error) {
    // A missing schema is not a crash: the console renders an explicit setup
    // state instead of pretending there is data.
    return {
      user,
      supabase,
      memberships: [],
      workspace: null,
      role: null,
    };
  }

  const memberships: WorkspaceMembership[] = [];
  for (const row of (data ?? []) as unknown as Array<{
    role: Role;
    workspaces: Workspace | Workspace[] | null;
  }>) {
    const ws = Array.isArray(row.workspaces) ? row.workspaces[0] : row.workspaces;
    if (!ws) continue;
    memberships.push({ workspace: ws, role: row.role });
  }

  const cookieStore = await cookies();
  const preferred = cookieStore.get(WORKSPACE_COOKIE)?.value;
  const active =
    memberships.find((m) => m.workspace.id === preferred) ?? memberships[0] ?? null;

  return {
    user,
    supabase,
    memberships,
    workspace: active?.workspace ?? null,
    role: active?.role ?? null,
  };
}

/** True when the role is at least the required rank. */
export function can(role: Role | null, minimum: Role): boolean {
  if (!role) return false;
  return ROLE_RANK[role] >= ROLE_RANK[minimum];
}

/** Throws instead of silently allowing a mutation the role cannot perform. */
export function requireRole(role: Role | null, minimum: Role): void {
  if (!can(role, minimum)) {
    throw new Error("Your role does not allow this action.");
  }
}
