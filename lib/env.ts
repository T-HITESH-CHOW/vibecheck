/**
 * Public environment access.
 *
 * Only values the browser legitimately needs are read here. The service-role
 * key has no accessor in this module and must never gain one.
 */

function firstSet(...values: Array<string | undefined>): string {
  for (const value of values) {
    if (value && value.trim()) return value.trim();
  }
  return "";
}

/**
 * `NEXT_PUBLIC_*` is inlined at build time; the non-public names are only
 * available to the server. Both are legitimate for the URL and the publishable
 * / anon key, which are public by design and protected by row-level security.
 *
 * Every read below must stay a static `process.env.NAME` member expression.
 * Next.js only inlines the exact forms it can see at build time, so a dynamic
 * `process.env[name]` lookup leaves the browser (and edge middleware) with
 * nothing even when the variable is configured. Non-public names become
 * `undefined` in a client bundle, which is what the fallbacks expect.
 */
export const SUPABASE_URL = firstSet(
  process.env.NEXT_PUBLIC_SUPABASE_URL,
  process.env.SUPABASE_URL,
);

export const SUPABASE_ANON_KEY = firstSet(
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY,
  process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY,
  process.env.SUPABASE_ANON_KEY,
  process.env.SUPABASE_PUBLISHABLE_KEY,
);

export const BACKEND_URL = (
  process.env.NEXT_PUBLIC_BACKEND_URL ??
  process.env.BACKEND_PUBLIC_URL ??
  ""
).trim();

export const SITE_URL = (
  process.env.NEXT_PUBLIC_SITE_URL ?? "http://localhost:3000"
).trim();

export type SupabasePublicConfig = { url: string; key: string };

/**
 * Next.js only inlines `NEXT_PUBLIC_*` into the browser bundle. A deployment
 * that stores the Supabase values as `SUPABASE_URL` / `SUPABASE_ANON_KEY` (as
 * the existing Vercel project does) would therefore leave every browser-side
 * client unconfigured, even though the server works. The root layout injects
 * those public values into the document at request time, and the browser reads
 * them here.
 */
declare global {
  interface Window {
    __VIBECHECK_PUBLIC__?: {
      supabaseUrl?: string;
      supabaseAnonKey?: string;
      backendUrl?: string;
    };
  }
}

function isHttpUrl(value: string): boolean {
  return /^https?:\/\/[^\s]+$/i.test(value);
}

/**
 * A Supabase JWT carries its role in the payload. Decoding it (without
 * verifying it) is enough to refuse a service-role key that was pasted into a
 * public variable: using one in the browser would bypass every RLS policy.
 */
export function looksLikeServiceRoleKey(key: string): boolean {
  const parts = key.split(".");
  if (parts.length !== 3) return false;
  try {
    const payload = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const decoded = atob(payload.padEnd(Math.ceil(payload.length / 4) * 4, "="));
    return /"role"\s*:\s*"service_role"/.test(decoded);
  } catch {
    return false;
  }
}

export function readRuntimePublicConfig(): SupabasePublicConfig | null {
  if (typeof window === "undefined") return null;
  const injected = window.__VIBECHECK_PUBLIC__;
  const url = injected?.supabaseUrl?.trim();
  const key = injected?.supabaseAnonKey?.trim();
  return url && key ? { url, key } : null;
}

export function supabasePublicConfig(): SupabasePublicConfig | null {
  if (SUPABASE_URL && SUPABASE_ANON_KEY) {
    return { url: SUPABASE_URL, key: SUPABASE_ANON_KEY };
  }
  return readRuntimePublicConfig();
}

/**
 * Why authentication cannot be configured in this environment, phrased so the
 * message names the variable that is actually missing. `null` means configured.
 */
export function supabaseConfigProblem(): string | null {
  const config = supabasePublicConfig();
  if (config) {
    if (!isHttpUrl(config.url)) {
      return `The Supabase URL "${config.url}" is not a valid http(s) URL. Set NEXT_PUBLIC_SUPABASE_URL to your project URL (https://<project>.supabase.co).`;
    }
    if (looksLikeServiceRoleKey(config.key)) {
      return "The configured Supabase key is a service-role key. Replace it with the publishable/anon key; the service-role key must never reach the browser.";
    }
    return null;
  }

  const urlSet = Boolean(SUPABASE_URL);
  const keySet = Boolean(SUPABASE_ANON_KEY);
  if (!urlSet && !keySet) {
    return "This deployment has no Supabase URL or key. Set NEXT_PUBLIC_SUPABASE_URL and NEXT_PUBLIC_SUPABASE_ANON_KEY (or SUPABASE_URL and SUPABASE_ANON_KEY) for this environment, then redeploy.";
  }
  if (!urlSet) {
    return "The Supabase URL is missing. Set NEXT_PUBLIC_SUPABASE_URL (https://<project>.supabase.co) for this environment, then redeploy.";
  }
  if (!keySet) {
    return "The Supabase publishable key is missing. Set NEXT_PUBLIC_SUPABASE_ANON_KEY (sb_publishable_… or the legacy anon JWT) for this environment, then redeploy.";
  }
  return "Supabase is not configured for this deployment.";
}

export function supabaseConfigured(): boolean {
  return supabaseConfigProblem() === null;
}

export function assertSupabaseConfigured(): SupabasePublicConfig {
  const problem = supabaseConfigProblem();
  const config = supabasePublicConfig();
  if (problem || !config) {
    throw new Error(problem ?? "Supabase is not configured for this deployment.");
  }
  return config;
}
