import "server-only";

/**
 * Deployment state of the GitHub App integration.
 *
 * The integration spans two deployments, and each needs different variables:
 *
 * - the Next.js app (Vercel) builds the install URL and signs the `state`
 *   parameter, so it needs GITHUB_APP_SLUG and GITHUB_STATE_SECRET;
 * - the FastAPI service verifies the installation with GitHub and mints
 *   installation tokens, so it needs GITHUB_APP_ID and GITHUB_PRIVATE_KEY
 *   (plus GITHUB_STATE_SECRET / GITHUB_WEBHOOK_SECRET).
 *
 * Reporting one merged "credentials are missing" list was misleading: it named
 * backend variables in a browser message on a deployment whose actual problem
 * was a missing backend URL. This module answers each side separately and only
 * ever returns variable *names*, never values.
 */

const PROBE_TIMEOUT_MS = 2500;

export type GitHubSetup = {
  /** Set when this (frontend) deployment cannot start the install flow. */
  frontendProblem: string | null;
  /** Set when the assessment service cannot complete the flow. */
  backendProblem: string | null;
  /** True only when both sides are configured and the backend answered. */
  ready: boolean;
};

export function frontendGitHubConfigured(): boolean {
  const slug = (process.env.GITHUB_APP_SLUG ?? "").trim();
  const state = (process.env.GITHUB_STATE_SECRET ?? "").trim();
  return Boolean(slug && state);
}

export function githubBackendOrigin(): string | null {
  const origin = (
    process.env.BACKEND_PUBLIC_URL ??
    process.env.NEXT_PUBLIC_BACKEND_URL ??
    ""
  )
    .trim()
    .replace(/\/+$/, "");
  return origin || null;
}

export function frontendGitHubProblem(): string | null {
  const missing: string[] = [];
  if (!(process.env.GITHUB_APP_SLUG ?? "").trim()) missing.push("GITHUB_APP_SLUG");
  if (!(process.env.GITHUB_STATE_SECRET ?? "").trim()) missing.push("GITHUB_STATE_SECRET");
  if (missing.length === 0) return null;
  return `This website deployment is missing ${missing.join(
    " and ",
  )}. They are set in Vercel (Project → Settings → Environment Variables, Production) and require a redeploy.`;
}

type BackendStatus = {
  configured?: boolean;
  app_slug?: string | null;
  scope?: string;
};

/**
 * Asks the assessment service whether it holds GitHub App credentials.
 *
 * Bounded and briefly cached: this is public capability metadata, not workspace
 * data, and a cold backend must not stall the settings page.
 */
export async function readGitHubSetup(): Promise<GitHubSetup> {
  const frontendProblem = frontendGitHubProblem();
  const origin = githubBackendOrigin();

  if (!origin) {
    return {
      frontendProblem,
      backendProblem:
        "The console has no assessment service URL on this deployment (BACKEND_PUBLIC_URL is not set in Vercel), so an installation cannot be stored.",
      ready: false,
    };
  }

  try {
    const response = await fetch(`${origin}/v1/integrations/github`, {
      next: { revalidate: 30 },
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });

    if (response.status === 404) {
      return {
        frontendProblem,
        backendProblem: `The service at ${origin} does not expose the GitHub status endpoint. Deploy the current FastAPI backend.`,
        ready: false,
      };
    }
    if (!response.ok) {
      return {
        frontendProblem,
        backendProblem: `The assessment service answered ${response.status} when asked for its GitHub status.`,
        ready: false,
      };
    }

    const status = (await response.json()) as BackendStatus;
    const backendProblem = status.configured
      ? null
      : "The assessment service is missing GITHUB_APP_ID and/or GITHUB_PRIVATE_KEY (plus GITHUB_STATE_SECRET). They are set on the backend host, not in Vercel.";

    return { frontendProblem, backendProblem, ready: !frontendProblem && !backendProblem };
  } catch {
    return {
      frontendProblem,
      backendProblem: `Could not reach the assessment service at ${origin} to confirm its GitHub configuration.`,
      ready: false,
    };
  }
}
