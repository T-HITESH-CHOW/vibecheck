import type { NextRequest } from "next/server";

import { updateSession } from "@/lib/supabase/middleware";

export async function middleware(request: NextRequest) {
  return updateSession(request);
}

export const config = {
  matcher: [
    /*
     * Refresh sessions on application and auth routes only. Static assets and
     * the marketing pages skip the middleware entirely.
     */
        "/app/:path*",
    /* The scanner is product functionality, not marketing: it needs a session
     * and sends signed-out visitors to /login?next=/scan. */
    "/scan",
    /* The console alias; it redirects to /app, which is gated as well. */
    "/workspace",
    /* Real scans are gated: without this the route runs unauthenticated. */
    "/api/scan/:path*",
    "/login",
    "/register",
    "/forgot-password",
    "/reset-password",
    "/invite/:path*",
    "/auth/:path*",
  ],
};
