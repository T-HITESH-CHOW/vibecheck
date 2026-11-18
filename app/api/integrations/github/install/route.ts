import { NextResponse, type NextRequest } from "next/server";

import {
  frontendGitHubProblem,
  githubBackendOrigin,
} from "@/lib/github-config";
import { githubStateConfigured, signGitHubState } from "@/lib/github-state";
import { getSupabaseServerClient, getUser } from "@/lib/supabase/server";

/**
 * GET /api/integrations/github/install?workspace=<uuid>
 *
 * Starts the GitHub App installation for one workspace. The signed state carries
 * the workspace and user, so the callback can verify both instead of trusting a
 * query string. Nothing is stored here.
 */
export async function GET(request: NextRequest) {
  const url = request.nextUrl;
  const workspaceId = (url.searchParams.get("workspace") ?? "").trim();

  const user = await getUser();
  if (!user) {
    const next = `${url.pathname}${url.search}`;
    return NextResponse.redirect(
      new URL(`/login?next=${encodeURIComponent(next)}`, url.origin),
    );
  }

  const slug = (process.env.GITHUB_APP_SLUG ?? "").trim();
  if (!slug || !githubStateConfigured()) {
    return NextResponse.redirect(new URL("/app/settings?github=unconfigured", url.origin));
  }

  if (!workspaceId) {
    return NextResponse.redirect(new URL("/app/settings?github=workspace_missing", url.origin));
  }

  // Do not send anyone to GitHub unless the return trip can actually store the
  // installation: the backend is what verifies it with GitHub and persists it.
  const backendOrigin = githubBackendOrigin();
  if (!backendOrigin) {
    return NextResponse.redirect(new URL("/app/settings?github=backend_unconfigured", url.origin));
  }
  if (frontendGitHubProblem() === null) {
    try {
      const probe = await fetch(`${backendOrigin}/v1/integrations/github`, {
        cache: "no-store",
        signal: AbortSignal.timeout(2500),
      });
      if (!probe.ok) {
        return NextResponse.redirect(
          new URL("/app/settings?github=app_unconfigured", url.origin),
        );
      }
      const status = (await probe.json()) as { configured?: boolean };
      if (!status.configured) {
        return NextResponse.redirect(
          new URL("/app/settings?github=app_unconfigured", url.origin),
        );
      }
    } catch {
      return NextResponse.redirect(
        new URL("/app/settings?github=backend_unreachable", url.origin),
      );
    }
  }

  const supabase = await getSupabaseServerClient();
  const { data: membership } = await supabase
    .from("workspace_members")
    .select("role")
    .eq("workspace_id", workspaceId)
    .eq("user_id", user.id)
    .maybeSingle();

  if (!membership || !["owner", "admin"].includes(membership.role as string)) {
    return NextResponse.redirect(new URL("/app/settings?github=forbidden", url.origin));
  }

  const state = signGitHubState({ workspaceId, userId: user.id });
  const install = new URL(`https://github.com/apps/${slug}/installations/new`);
  install.searchParams.set("state", state);

  return NextResponse.redirect(install);
}
