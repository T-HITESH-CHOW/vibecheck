import { NextResponse, type NextRequest } from "next/server";

import { safeNextPath } from "@/lib/safe-next";
import { getSupabaseServerClient } from "@/lib/supabase/server";

/**
 * GET /auth/callback
 *
 * Finishes a Supabase email journey (signup confirmation, recovery, invite,
 * email change) and stores the result as cookie-bound session, then redirects
 * to the requested in-app path.
 *
 * Two shapes are accepted:
 *  - `?code=…` — the PKCE code flow, valid in the browser that started it
 *    because the verifier lives in that browser's cookie.
 *  - `?token_hash=…&type=…` — the email OTP flow, which works when the link is
 *    opened on a different device. Supabase's email templates are configured
 *    with `{{ .TokenHash }}` for this (see docs/AUTH_REQUIRED_CONFIGURATION.md).
 */

const OTP_TYPES = [
  "signup",
  "invite",
  "recovery",
  "email_change",
  "magiclink",
  "email",
] as const;

type OtpType = (typeof OTP_TYPES)[number];

function isOtpType(value: string | null): value is OtpType {
  return Boolean(value && (OTP_TYPES as readonly string[]).includes(value));
}

export async function GET(request: NextRequest) {
  const url = request.nextUrl;
  const code = url.searchParams.get("code");
  const tokenHash = url.searchParams.get("token_hash");
  const type = url.searchParams.get("type");
  // Only relative in-app paths are accepted: an absolute URL, a protocol
  // relative `//host` or a backslash variant here would be an open redirect.
  const next = safeNextPath(url.searchParams.get("next"));

  const providerError =
    url.searchParams.get("error_description") ?? url.searchParams.get("error");
  if (providerError) {
    const failure = new URL("/login", url.origin);
    failure.searchParams.set("error", "callback_failed");
    return NextResponse.redirect(failure);
  }

  if (!code && !(tokenHash && isOtpType(type))) {
    return NextResponse.redirect(new URL("/login?error=missing_code", url.origin));
  }

  let supabase;
  try {
    supabase = await getSupabaseServerClient();
  } catch {
    // Missing configuration: say so instead of pretending the link worked.
    return NextResponse.redirect(
      new URL("/login?error=callback_failed", url.origin),
    );
  }

  const { error } = tokenHash && isOtpType(type)
    ? await supabase.auth.verifyOtp({ token_hash: tokenHash, type })
    : await supabase.auth.exchangeCodeForSession(code as string);

  if (error) {
    const failure = new URL("/login", url.origin);
    failure.searchParams.set("error", "callback_failed");
    return NextResponse.redirect(failure);
  }

  return NextResponse.redirect(new URL(next, url.origin));
}
