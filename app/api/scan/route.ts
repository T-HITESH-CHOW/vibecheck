import { NextResponse } from "next/server";

import {
  consumeScanQuota,
  refundScanQuota,
  type ScanQuotaState,
} from "@/lib/quota";
import { reportAccessToken, withReportToken } from "@/lib/scan/report-token";
import { ScanError, runUrlScan } from "@/lib/scan/runner";
import { getSupabaseServerClient } from "@/lib/supabase/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 300;

const WINDOW_MS = 10 * 60 * 1000;
const MAX_PER_WINDOW = 6;
const MAX_CONCURRENT = 2;

const recent = new Map<string, number[]>();
let active = 0;

function rateLimited(key: string): boolean {
  const now = Date.now();
  const hits = (recent.get(key) ?? []).filter((at) => now - at < WINDOW_MS);
  if (hits.length >= MAX_PER_WINDOW) {
    recent.set(key, hits);
    return true;
  }
  hits.push(now);
  recent.set(key, hits);
  // Keep the map from growing without bound in a long-lived dev process.
  if (recent.size > 500) {
    for (const [entry, times] of recent) {
      if (times.every((at) => now - at >= WINDOW_MS)) recent.delete(entry);
    }
  }
  return false;
}

function errorResponse(
  message: string,
  status: number,
  quota?: ScanQuotaState,
) {
  return NextResponse.json(
    quota ? { status: "error", message, quota } : { status: "error", message },
    { status },
  );
}

export async function POST(request: Request) {
  const forwarded = request.headers.get("x-forwarded-for") ?? "";
  const ip = forwarded.split(",")[0]?.trim() || "local";

  if (rateLimited(ip)) {
    return errorResponse(
      "Too many scans from this address. Wait a few minutes before scanning again.",
      429,
    );
  }

  if (active >= MAX_CONCURRENT) {
    return errorResponse(
      "Two scans are already running. Try again in a moment.",
      429,
    );
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return errorResponse("Send a JSON body with a url field.", 400);
  }

  const url =
    typeof body === "object" && body !== null && "url" in body
      ? (body as { url?: unknown }).url
      : undefined;
  const rawRequestId =
    typeof body === "object" && body !== null && "requestId" in body
      ? (body as { requestId?: unknown }).requestId
      : undefined;
  const requestId =
    typeof rawRequestId === "string" &&
    rawRequestId.length >= 8 &&
    rawRequestId.length <= 64
      ? rawRequestId
      : null;

  if (typeof url !== "string" || !url.trim()) {
    return errorResponse("Enter a URL to scan.", 400);
  }

  // The allowance is checked before any work starts. The database does the
  // counting (row-locked), so firing several requests at once cannot spend more
  // than the account has.
  let supabase;
  try {
    supabase = await getSupabaseServerClient();
  } catch {
    return errorResponse(
      "Scanning needs a signed-in session. Sign in and try again.",
      401,
    );
  }

  const consumed = await consumeScanQuota(supabase, {
    requestId,
    route: "url_scan",
  });
  if (!consumed.ok) {
    return errorResponse(consumed.message, consumed.status, consumed.state);
  }

  active += 1;
  try {
    const result = await runUrlScan(url);

    // The report lives on this host, not in a database row, so the download
    // links are bound to the user who ran the scan. Without a token the files
    // are not served at all.
    const {
      data: { user },
    } = await supabase.auth.getUser();
    const token = user ? reportAccessToken(result.id, user.id) : null;
    const downloads = token
      ? {
          pdfUrl: result.pdfUrl ? withReportToken(result.pdfUrl, token) : null,
          htmlUrl: withReportToken(result.htmlUrl, token),
        }
      : { pdfUrl: null, htmlUrl: "" };

    return NextResponse.json({
      status: "ok",
      ...result,
      ...downloads,
      quota: consumed.state,
    });
  } catch (error) {
    // Nothing was accepted into a job, so the scan is given back. A failing
    // target never costs the user one of their three.
    await refundScanQuota(supabase, consumed.key);

    if (error instanceof ScanError) {
      return errorResponse(error.message, error.status, {
        ...consumed.state,
        used: Math.max(consumed.state.used - 1, 0),
        remaining: Math.min(consumed.state.remaining + 1, consumed.state.limit),
        locked: false,
        resetAt: null,
      });
    }
    console.error("[scan] unexpected failure", error);
    return errorResponse("The scan failed unexpectedly.", 500, {
      ...consumed.state,
      used: Math.max(consumed.state.used - 1, 0),
      remaining: Math.min(consumed.state.remaining + 1, consumed.state.limit),
      locked: false,
      resetAt: null,
    });
  } finally {
    active -= 1;
  }
}
