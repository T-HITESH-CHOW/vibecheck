import { getUser } from "@/lib/supabase/server";

import { verifyReportAccess } from "./report-token";

/**
 * The gate both report download routes share.
 *
 * Order matters: no session means 401, a token that does not belong to this user
 * and scan means 404 (not 403 — a stranger learns nothing about whether the scan
 * exists), and only then is the file read.
 */
export async function authoriseReportRequest(
  scanId: string,
  token: string | null,
): Promise<Response | null> {
  const user = await getUser().catch(() => null);
  if (!user) {
    return new Response("Sign in to download this report.", { status: 401 });
  }
  if (!verifyReportAccess(scanId, user.id, token)) {
    return new Response("Report not found", { status: 404 });
  }
  return null;
}
