/**
 * Return destinations after authentication.
 *
 * Only same-origin, relative paths are accepted: a protocol-relative value
 * (`//evil.test`), a backslash trick (`/\\evil.test`) or an absolute URL would
 * turn the login flow into an open redirect.
 */
export function safeNextPath(raw: string | null | undefined, fallback = "/app"): string {
  if (!raw) return fallback;
  const value = raw.trim();
  if (!value.startsWith("/")) return fallback;
  if (value.startsWith("//") || value.startsWith("/\\")) return fallback;
  if (value.includes("\\")) return fallback;
  if (/^\/\s*[a-z]+:/i.test(value)) return fallback;
  return value;
}
