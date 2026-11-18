import "server-only";

import { createServerClient } from "@supabase/ssr";
import { cookies } from "next/headers";
import { cache } from "react";
import type { SupabaseClient, User } from "@supabase/supabase-js";

import {
  SUPABASE_ANON_KEY,
  SUPABASE_URL,
  supabaseConfigProblem,
} from "@/lib/env";

/**
 * Server Supabase client bound to the request's cookies.
 *
 * Uses the anon key plus the user's session, so every query is still subject
 * to row-level security. The service-role key is never used in this module.
 *
 * Wrapped in React `cache()`: a layout and its page render inside the same
 * request, and creating one client per call also re-read the whole cookie jar
 * every time. One client per request is enough and keeps the session bound to
 * the same cookie snapshot.
 */
export const getSupabaseServerClient = cache(async (): Promise<SupabaseClient> => {
  const problem = supabaseConfigProblem();

  if (problem) {
    // Failing here with the actual reason beats letting @supabase/ssr throw
    // "supabaseUrl is required" from deep inside a request handler.
    throw new Error(`Supabase server client unavailable: ${problem}`);
  }

  const cookieStore = await cookies();

  return createServerClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
    cookies: {
      getAll() {
        return cookieStore.getAll();
      },
      setAll(cookiesToSet) {
        try {
          for (const { name, value, options } of cookiesToSet) {
            cookieStore.set(name, value, options);
          }
        } catch {
          // Called from a server component: middleware refreshes the session
          // instead. Safe to ignore.
        }
      },
    },
  });
});

/**
 * Returns the signed-in user, or null.
 *
 * `auth.getUser()` round-trips to the auth server, so it is cached per request:
 * the console layout and the page inside it both need the same answer, and
 * asking twice doubled the cost of every navigation.
 */
export const getUser = cache(async (): Promise<User | null> => {
  if (supabaseConfigProblem()) return null;
  const supabase = await getSupabaseServerClient();
  const { data, error } = await supabase.auth.getUser();
  if (error) return null;
  return data.user ?? null;
});
