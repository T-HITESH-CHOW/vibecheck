/**
 * Backend origin resolution for the browser.
 *
 * The console talks to the FastAPI assessment service. That origin comes from
 * one variable — `NEXT_PUBLIC_BACKEND_URL` (inlined at build time) — or from
 * `BACKEND_PUBLIC_URL`, which the root layout injects at request time so a
 * deployment does not need to rebuild to point at the service.
 *
 * A missing origin, a malformed origin and a localhost origin on a public site
 * are three different problems, and each one is reported as itself.
 */

const LOCAL_HOSTNAMES = new Set(["localhost", "127.0.0.1", "0.0.0.0", "::1"]);

export type BackendOriginResult = {
  origin: string | null;
  problem: string | null;
};

export function isLocalHostname(hostname: string): boolean {
  const value = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  return LOCAL_HOSTNAMES.has(value) || value === "::1";
}

function parseHttpOrigin(value: string): URL | null {
  try {
    const url = new URL(value);
    return url.protocol === "http:" || url.protocol === "https:" ? url : null;
  } catch {
    return null;
  }
}

/**
 * `configured` is the build-time public value, `injected` the runtime-injected
 * one. The first non-empty wins; `pageHost` is the hostname the browser is on,
 * used to catch a localhost backend shipped to production.
 */
/** Current runtime's backend origin, with the reason when it is unusable. */
export function backendOrigin(): BackendOriginResult {
  const configured =
    process.env.NEXT_PUBLIC_BACKEND_URL ?? process.env.BACKEND_PUBLIC_URL ?? "";
  const browser = typeof window !== "undefined";

  return chooseBackendOrigin({
    configured,
    injected: browser ? window.__VIBECHECK_PUBLIC__?.backendUrl ?? "" : "",
    pageHost: browser ? window.location.hostname : null,
  });
}

export function chooseBackendOrigin(input: {
  configured?: string | null;
  injected?: string | null;
  pageHost?: string | null;
}): BackendOriginResult {
  const candidate = (input.configured ?? "").trim() || (input.injected ?? "").trim();

  if (!candidate) {
    return {
      origin: null,
      problem:
        "NEXT_PUBLIC_BACKEND_URL (or BACKEND_PUBLIC_URL) is not set for this deployment, so the assessment service cannot be reached.",
    };
  }

  const url = parseHttpOrigin(candidate);
  if (!url) {
    return {
      origin: null,
      problem: `The configured assessment service URL "${candidate}" is not a valid http(s) origin.`,
    };
  }

  const pageHost = (input.pageHost ?? "").trim().toLowerCase();
  if (isLocalHostname(url.hostname) && pageHost && !isLocalHostname(pageHost)) {
    return {
      origin: null,
      problem: `The configured assessment service URL points at ${url.hostname}, which is only reachable during local development. Set NEXT_PUBLIC_BACKEND_URL to the deployed backend origin.`,
    };
  }

  return { origin: url.origin, problem: null };
}
