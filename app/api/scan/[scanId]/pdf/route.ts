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

  // The report belongs to the user who ran the scan: the link carries a signed
  // token and the session must match it.
  const token = new URL(request.url).searchParams.get("token");
  const denied = await authoriseReportRequest(scanId, token);
  if (denied) return denied;

  try {
    const file = await readFile(path.join(SCAN_ROOT, scanId, "report.pdf"));
    return new Response(new Uint8Array(file), {
      headers: {
        "content-type": "application/pdf",
        "content-disposition": `attachment; filename="vibecheck-report-${scanId.slice(0, 8)}.pdf"`,
        "cache-control": "no-store",
      },
    });
  } catch {
    return new Response("Report not found", { status: 404 });
  }
}
