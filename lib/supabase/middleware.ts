import { NextResponse, type NextRequest } from "next/server";
import { createServerClient } from "@supabase/ssr";

import { USER_EMAIL_HEADER, USER_ID_HEADER } from "@/lib/auth/headers";
import { SUPABASE_ANON_KEY, SUPABASE_URL, supabaseConfigProblem } from "@/lib/env";
import { safeNextPath } from "@/lib/safe-next";

/** Routes that require a session.
 *
 * `/scan` is product functionality, not marketing: the scanner sends evidence to
 * the backend, so a signed-out visitor is redirected with `?next=/scan` instead
 * of seeing a form that cannot run. `/workspace` is an alias for the console. */
const PROTECTED_PREFIXES = ["/app", "/invite", "/scan", "/workspace"];

/** Routes that should bounce an already-signed-in visitor.
 *
 * /reset-password is deliberately absent: the recovery callback signs the
 * visitor in first, so bouncing them to /app would make the reset form
 * unreachable. */
const AUTH_ROUTES = ["/login", "/register", "/forgot-password"];

/** API routes for the scanner. They answer 401 JSON instead of redirecting. */
const SCAN_API = "/api/scan";

// The identity headers are always deleted from the inbound request first: they
// are only trustworthy when this middleware writes them, so a client-supplied
// value can never be mistaken for a verified one.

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
  const headers = new Headers(request.headers);
  headers.delete(USER_ID_HEADER);
  headers.delete(USER_EMAIL_HEADER);

  let response = NextResponse.next({ request: { headers } });

  const { pathname, search } = request.nextUrl;
  const isScanApi = matchesPrefix(pathname, SCAN_API);
  const isProtected = PROTECTED_PREFIXES.some((p) => matchesPrefix(pathname, p));

  // No auth configured: the public site keeps working, but the scan surface
  // fails closed — it cannot verify a session, so it refuses to run. Protected
  // pages still redirect with the intended destination, so a later deployment
  // does not change the shape of the journey.
  if (supabaseConfigProblem()) {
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
          headers.set("cookie", request.headers.get("cookie") ?? "");
        }
        response = NextResponse.next({ request: { headers } });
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
    // A signed-in visitor who followed `?next=/app/projects` continues there
    // instead of being dropped on the overview.
    const url = request.nextUrl.clone();
    url.pathname = safeNextPath(request.nextUrl.searchParams.get("next"));
    url.search = "";
    return NextResponse.redirect(url);
  }

  if (user) {
    // The identity is already verified against the auth server above. Handing it
    // to the server components removes a second `auth.getUser()` round trip from
    // every console navigation without trusting anything the browser sent.
    headers.set(USER_ID_HEADER, user.id);
    headers.set(USER_EMAIL_HEADER, user.email ?? "");
    const refreshed = NextResponse.next({ request: { headers } });
    // Preserve any cookies Supabase rotated during the check.
    for (const cookie of response.cookies.getAll()) {
      refreshed.cookies.set(cookie);
    }
    return refreshed;
  }

  return response;
}
