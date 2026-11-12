import { NextResponse, type NextRequest } from "next/server";
import { createServerClient } from "@supabase/ssr";

import { SUPABASE_ANON_KEY, SUPABASE_URL } from "@/lib/env";

/** Routes that require a session. Everything else is public — including /scan,
 * which is readable signed out and asks for an account when a scan is started. */
const PROTECTED_PREFIXES = ["/app", "/invite"];

/** Routes that should bounce an already-signed-in visitor. */
const AUTH_ROUTES = [
  "/login",
  "/register",
  "/forgot-password",
  "/reset-password",
];

/** API routes for the scanner. They answer 401 JSON instead of redirecting. */
const SCAN_API = "/api/scan";

function matchesPrefix(pathname: string, prefix: string): boolean {
  return pathname === prefix || pathname.startsWith(`${prefix}/`);
}

function loginRedirect(
  request: NextRequest,
  pathname: string,
  search: string,
): NextResponse {
  const url = request.nextUrl.clone();
  url.pathname = "/login";
  url.search = "";
  url.searchParams.set("next", `${pathname}${search}`);
  return NextResponse.redirect(url);
}

function scanApiRequired(): NextResponse {
  return NextResponse.json(
    {
      status: "error",
      message: "Sign in to run a scan and view its report.",
    },
    { status: 401 },
  );
}

export async function updateSession(request: NextRequest) {
  let response = NextResponse.next({ request });

  const { pathname, search } = request.nextUrl;
  const isScanApi = matchesPrefix(pathname, SCAN_API);
  const isProtected = PROTECTED_PREFIXES.some((p) => matchesPrefix(pathname, p));

  // No auth configured: the public site keeps working, but the scan surface
  // fails closed — it cannot verify a session, so it refuses to run. Protected
  // pages still redirect with the intended destination, so a later deployment
  // does not change the shape of the journey.
  if (!SUPABASE_URL || !SUPABASE_ANON_KEY) {
    if (isScanApi) return scanApiRequired();
    if (isProtected) return loginRedirect(request, pathname, search);
    return response;
  }

  const supabase = createServerClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
    cookies: {
      getAll() {
        return request.cookies.getAll();
      },
      setAll(cookiesToSet) {
        for (const { name, value } of cookiesToSet) {
          request.cookies.set(name, value);
        }
        response = NextResponse.next({ request });
        for (const { name, value, options } of cookiesToSet) {
          response.cookies.set(name, value, options);
        }
      },
    },
  });

  // getUser() (not getSession()) revalidates the JWT with the auth server.
  const {
    data: { user },
  } = await supabase.auth.getUser();

  if (!user && isScanApi) {
    return scanApiRequired();
  }

  if (!user && isProtected) {
    return loginRedirect(request, pathname, search);
  }

  if (user && AUTH_ROUTES.includes(pathname)) {
    const url = request.nextUrl.clone();
    url.pathname = "/app";
    url.search = "";
    return NextResponse.redirect(url);
  }

  return response;
}
