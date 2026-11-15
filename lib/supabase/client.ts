"use client";

import { createBrowserClient } from "@supabase/ssr";
import type { SupabaseClient } from "@supabase/supabase-js";

import { supabaseConfigProblem, supabasePublicConfig } from "@/lib/env";

let client: SupabaseClient | null = null;
let clientKey = "";

/**
 * Browser Supabase client.
 *
 * Sessions live in cookies so the server can read them, which is what lets
 * middleware refresh the token and server components render authenticated
 * pages without a client round trip.
 *
 * Created lazily: the marketing site must render even when auth is not
 * configured in the current environment.
 */
export function getSupabaseBrowserClient(): SupabaseClient {
  const problem = supabaseConfigProblem();
  const config = supabasePublicConfig();

  if (problem || !config) {
    throw new Error(
      problem ??
        "Supabase is not configured for this deployment. Set NEXT_PUBLIC_SUPABASE_URL and NEXT_PUBLIC_SUPABASE_ANON_KEY, then redeploy.",
    );
  }

  // The runtime-injected config can arrive after the first render, so the
  // instance is keyed on the values it was created with.
  const key = `${config.url}|${config.key}`;
  if (!client || clientKey !== key) {
    client = createBrowserClient(config.url, config.key);
    clientKey = key;
  }
  return client;
}
