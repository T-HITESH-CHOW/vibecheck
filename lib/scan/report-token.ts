import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

/**
 * Report download authorisation.
 *
 * A URL scan's HTML/PDF is written to the scanning host's temp directory, not to
 * a database row, so there is no workspace to check against. The link therefore
 * carries an HMAC over (scan id, user id) and the download route refuses it
 * unless the *current* session belongs to that user. A signed-in stranger who
 * learns another scan's id cannot read it, and neither can an anonymous client.
 *
 * The key is `SCAN_SECRET` when configured, otherwise a per-process random key.
 * A per-process key is enough: the files are local to the instance that wrote
 * them, so a link generated on one instance was never downloadable from another.
 */

const EXPIRY_MS = 24 * 60 * 60 * 1000;

const FALLBACK_KEY = randomBytes(32).toString("hex");

function key(): string {
  return (
    process.env.SCAN_SECRET?.trim() ||
    process.env.SUPABASE_JWT_SECRET?.trim() ||
    FALLBACK_KEY
  );
}

function sign(scanId: string, userId: string, issuedAt: number): string {
  return createHmac("sha256", key())
    .update(`${scanId}:${userId}:${issuedAt}`)
    .digest("base64url");
}

/** A token for one user's own scan, or `null` if the inputs are empty. */
export function reportAccessToken(
  scanId: string,
  userId: string,
  issuedAt: number = Date.now(),
): string | null {
  if (!scanId || !userId) return null;
  return `${issuedAt}.${sign(scanId, userId, issuedAt)}`;
}

/**
 * True only when `token` was issued for this scan **and this user** and has not
 * expired. Comparison is constant-time.
 */
export function verifyReportAccess(
  scanId: string,
  userId: string,
  token: string | null,
  now: number = Date.now(),
): boolean {
  if (!scanId || !userId || !token) return false;
  const [stamp, signature] = token.split(".");
  if (!stamp || !signature) return false;
  const issuedAt = Number(stamp);
  if (!Number.isFinite(issuedAt) || issuedAt > now + 60_000) return false;
  if (now - issuedAt > EXPIRY_MS) return false;

  const expected = sign(scanId, userId, issuedAt);
  const a = Buffer.from(signature);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

/** Adds the token to a report URL, preserving any other query parameters. */
export function withReportToken(url: string, token: string): string {
  const separator = url.includes("?") ? "&" : "?";
  return `${url}${separator}token=${encodeURIComponent(token)}`;
}
