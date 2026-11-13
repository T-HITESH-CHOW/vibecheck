/**
 * Public environment access.
 *
 * Only values the browser legitimately needs are read here. The service-role
 * key has no accessor in this module and must never gain one.
 */

export const SUPABASE_URL =
  process.env.NEXT_PUBLIC_SUPABASE_URL ?? process.env.SUPABASE_URL ?? "";

export const SUPABASE_ANON_KEY =
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY ??
  process.env.SUPABASE_ANON_KEY ??
  "";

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
 *
 * These values are public by design: the anon / `sb_publishable_` key is what
 * every Supabase browser client ships with, and row-level security is the
 * boundary. The service-role key is never part of this config.
 */
declare global {
  interface Window {
    __VIBECHECK_PUBLIC__?: { supabaseUrl?: string; supabaseAnonKey?: string };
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

export function supabaseConfigured(): boolean {
  return supabasePublicConfig() !== null;
}

export function assertSupabaseConfigured(): SupabasePublicConfig {
  const config = supabasePublicConfig();
  if (!config) {
    throw new Error(
      "Supabase is not configured for this deployment. Set NEXT_PUBLIC_SUPABASE_URL and NEXT_PUBLIC_SUPABASE_ANON_KEY (or SUPABASE_URL and SUPABASE_ANON_KEY for the server), then redeploy.",
    );
  }
  return config;
}
