import "server-only";

import type { SupabaseClient } from "@supabase/supabase-js";

/**
 * Free scan allowance (3 per account, restored 12 hours after exhaustion).
 *
 * All arithmetic happens inside PostgreSQL:
 *   * `consume_scan_quota` takes a row lock, so concurrent requests cannot both
 *     spend the last scan;
 *   * the reset window uses the database clock, never the browser's;
 *   * the counter is keyed by auth.uid(), so it is one allowance per account,
 *     regardless of workspace, project or device.
 *
 * This module only calls those functions with the signed-in user's cookie
 * session. It never uses the service-role key.
 */

export type ScanQuotaState = {
  limit: number;
  used: number;
  remaining: number;
  locked: boolean;
  /** ISO timestamp from the database: when the next 3 scans unlock. */
  resetAt: string | null;
  /** ISO timestamp from the database: the reference for the countdown. */
  serverTime: string | null;
};

export const QUOTA_UNAVAILABLE =
  "The free scan allowance is not available on this deployment. Apply supabase/migrations/20261124000000_scan_allowance.sql.";

type RawQuota = {
  limit?: unknown;
  used?: unknown;
  remaining?: unknown;
  locked?: unknown;
  reset_at?: unknown;
  server_time?: unknown;
};

function asState(value: unknown): ScanQuotaState | null {
  const raw = (Array.isArray(value) ? value[0] : value) as RawQuota | null;
  if (!raw || typeof raw !== "object") return null;
  const limit = Number(raw.limit);
  const remaining = Number(raw.remaining);
  if (!Number.isFinite(limit) || !Number.isFinite(remaining)) return null;
  return {
    limit,
    used: Number.isFinite(Number(raw.used)) ? Number(raw.used) : limit - remaining,
    remaining: Math.max(0, remaining),
    locked: Boolean(raw.locked),
    resetAt: typeof raw.reset_at === "string" ? raw.reset_at : null,
    serverTime: typeof raw.server_time === "string" ? raw.server_time : null,
  };
}

export function quotaUnavailableMessage(state: ScanQuotaState): string {
  const window = remainingWindow(state);
  return `Your free scans are used. Your next ${state.limit} scans will be available in ${window}.`;
}

/** "11h 42m", computed from two database timestamps. */
export function remainingWindow(state: ScanQuotaState): string {
  if (!state.resetAt) return "a few minutes";
  const reset = Date.parse(state.resetAt);
  const now = state.serverTime ? Date.parse(state.serverTime) : NaN;
  if (Number.isNaN(reset) || Number.isNaN(now)) return "a few minutes";
  const seconds = Math.max(0, Math.round((reset - now) / 1000));
  if (seconds <= 0) return "under a minute";
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  if (hours && minutes) return `${hours}h ${minutes}m`;
  if (hours) return `${hours}h`;
  if (minutes) return `${minutes}m`;
  return "under a minute";
}

export type QuotaRead =
  | { state: ScanQuotaState; error: null }
  | { state: null; error: string };

/** Read-only: safe to call on every dashboard render. */
export async function readScanQuota(
  supabase: SupabaseClient,
): Promise<QuotaRead> {
  const { data, error } = await supabase.rpc("scan_allowance", {});
  if (error) {
    return { state: null, error: QUOTA_UNAVAILABLE };
  }
  const state = asState(data);
  if (!state) return { state: null, error: QUOTA_UNAVAILABLE };
  return { state, error: null };
}

export type QuotaConsume =
  | { ok: true; key: string; state: ScanQuotaState }
  | { ok: false; status: number; message: string; state?: ScanQuotaState };

/**
 * Consume one scan before accepting work. Returns a key for `refundScanQuota`
 * when a later storage step fails, so a failure before acceptance costs
 * nothing.
 */
export async function consumeScanQuota(
  supabase: SupabaseClient,
  options: { requestId?: string | null; route: string },
): Promise<QuotaConsume> {
  // The exact string the database stores. A refund must reuse it byte for byte,
  // so it is built here rather than reconstructed after the call.
  const key = `${options.route}:${options.requestId ?? crypto.randomUUID()}`;

  const { data, error } = await supabase.rpc("consume_scan_quota", {
    p_dedupe_key: key,
    p_route: options.route,
  });

  if (error) {
    return { ok: false, status: 503, message: QUOTA_UNAVAILABLE };
  }

  const raw = (Array.isArray(data) ? data[0] : data) as
    | (RawQuota & { accepted?: unknown; duplicate?: unknown })
    | null;
  const state = asState(raw);

  if (raw?.duplicate) {
    return {
      ok: false,
      status: 409,
      message:
        "This scan request was already accepted. Open the existing result instead of submitting it again.",
      ...(state ? { state } : {}),
    };
  }

  if (!raw?.accepted || !state) {
    return {
      ok: false,
      status: 429,
      message: state
        ? quotaUnavailableMessage(state)
        : "Your free scans are used. Try again once the 12 hour window ends.",
      ...(state ? { state } : {}),
    };
  }

  return { ok: true, key, state };
}

/** Best effort: a refund failure must not hide the original error. */
export async function refundScanQuota(
  supabase: SupabaseClient,
  key: string,
): Promise<void> {
  await supabase.rpc("refund_scan_quota", { p_dedupe_key: key });
}
