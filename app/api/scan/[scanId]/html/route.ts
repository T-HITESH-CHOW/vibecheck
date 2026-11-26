import { readFile } from "node:fs/promises";
import path from "node:path";

import { authoriseReportRequest } from "@/lib/scan/report-access";
import { SCAN_ROOT } from "@/lib/scan/runner";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const SCAN_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export async function GET(
  request: Request,
  { params }: { params: Promise<{ scanId: string }> },
) {
  const { scanId } = await params;
  if (!SCAN_ID.test(scanId)) {
    return new Response("Not found", { status: 404 });
  }

  const token = new URL(request.url).searchParams.get("token");
  const denied = await authoriseReportRequest(scanId, token);
  if (denied) return denied;

  try {
    const html = await readFile(
      path.join(SCAN_ROOT, scanId, "report.html"),
      "utf8",
    );
    return new Response(html, {
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
      },
    });
  } catch {
    return new Response("Report not found", { status: 404 });
  }
}
