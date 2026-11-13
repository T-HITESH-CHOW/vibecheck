import "server-only";

import { createHmac, timingSafeEqual } from "node:crypto";

/**
 * Signed state for the GitHub App install round trip.
 *
 * GitHub returns the browser to the Setup URL with whatever `state` we sent, so
 * the state is how the callback knows which workspace and user asked to connect
 * an installation. It is HMAC-signed and short-lived, which keeps the callback
 * from becoming an unauthenticated way to attach an installation to a workspace.
 */

const TTL_SECONDS = 10 * 60;

function secret(): string | null {
  const value = process.env.GITHUB_STATE_SECRET;
  return value && value.trim() ? value.trim() : null;
}

export function githubStateConfigured(): boolean {
  return Boolean(secret());
}

export type GitHubState = { workspaceId: string; userId: string };

export function signGitHubState(
  input: GitHubState,
  now: number = Math.floor(Date.now() / 1000),
): string {
  const key = secret();
  if (!key) throw new Error("GITHUB_STATE_SECRET is not configured.");

  const payload = Buffer.from(
    JSON.stringify({ w: input.workspaceId, u: input.userId, e: now + TTL_SECONDS }),
  ).toString("base64url");
  const signature = createHmac("sha256", key).update(payload).digest("hex");
  return `${payload}.${signature}`;
}

export function verifyGitHubState(
  state: string | null | undefined,
  now: number = Math.floor(Date.now() / 1000),
): GitHubState | null {
  const key = secret();
  if (!key || !state) return null;

  const separator = state.lastIndexOf(".");
  if (separator <= 0) return null;

  const payload = state.slice(0, separator);
  const signature = state.slice(separator + 1);
  const expected = createHmac("sha256", key).update(payload).digest("hex");

  const given = Buffer.from(signature, "utf8");
  const want = Buffer.from(expected, "utf8");
  if (given.length !== want.length || !timingSafeEqual(given, want)) return null;

  try {
    const parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as {
      w?: unknown;
      u?: unknown;
      e?: unknown;
    };
    if (typeof parsed.w !== "string" || typeof parsed.u !== "string") return null;
    if (typeof parsed.e !== "number" || parsed.e < now) return null;
    return { workspaceId: parsed.w, userId: parsed.u };
  } catch {
    return null;
  }
}
