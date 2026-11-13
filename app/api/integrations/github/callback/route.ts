import { NextResponse, type NextRequest } from "next/server";

import { verifyGitHubState } from "@/lib/github-state";
import { getSupabaseServerClient, getUser } from "@/lib/supabase/server";

/**
 * GET /api/integrations/github/callback
 *
 * GitHub App Setup URL. Verifies the signed state against the current session,
 * then links the installation to that workspace through the backend, which
 * re-checks the caller's role and verifies the installation with GitHub before
 * storing it. A wrong or expired state never attaches anything.
 */
export async function GET(request: NextRequest) {
  const url = request.nextUrl;
  const settings = (reason: string) =>
    NextResponse.redirect(new URL(`/app/settings?github=${reason}`, url.origin));

  const state = verifyGitHubState(url.searchParams.get("state"));
  const user = await getUser();
  if (!state || !user || state.userId !== user.id) {
    return settings("state_invalid");
  }

  const installationId = Number(url.searchParams.get("installation_id"));
  if (!Number.isInteger(installationId) || installationId <= 0) {
    return settings("installation_missing");
  }

  const origin = (
    process.env.BACKEND_PUBLIC_URL ??
    process.env.NEXT_PUBLIC_BACKEND_URL ??
    ""
  ).replace(/\/+$/, "");
  if (!origin) return settings("backend_unconfigured");

  const supabase = await getSupabaseServerClient();
  const {
    data: { session },
  } = await supabase.auth.getSession();
  if (!session) return settings("state_invalid");

  let response: Response;
  try {
    response = await fetch(
      `${origin}/v1/workspaces/${encodeURIComponent(state.workspaceId)}/integrations/github/installations`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${session.access_token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ installation_id: installationId }),
        cache: "no-store",
      },
    );
  } catch {
    return settings("backend_unreachable");
  }

  if (!response.ok) {
    return settings(response.status === 503 ? "app_unconfigured" : "connect_failed");
  }

  return settings("connected");
}
