"use client";

import { useEffect } from "react";

/**
 * Console error boundary.
 *
 * A failed data render used to leave the previous screen in place with no
 * explanation, which reads as a hung application. This makes the failure
 * explicit and gives the user a retry that re-runs the server render, without
 * hiding the error or pretending the page loaded.
 */
export default function ConsoleError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    console.error("Console route failed:", error.message);
  }, [error]);

  return (
    <div role="alert" className="panel max-w-2xl p-6">
      <p className="eyebrow-plain mb-2">Console</p>
      <h1 className="display-sub text-fog">This page could not be loaded</h1>
      <p className="body-copy mt-2 text-[13px]">
        The request failed before the page finished rendering. Nothing was
        written or changed. Retrying re-runs the same request.
      </p>
      <p className="mt-3 font-mono text-[10.5px] break-words text-ash">
        {error.message}
        {error.digest ? ` · digest ${error.digest}` : ""}
      </p>
      <div className="mt-5 flex flex-wrap gap-2">
        <button type="button" onClick={reset} className="btn btn-primary h-9 px-3">
          Try again
        </button>
        <a href="/app" className="btn btn-outline h-9 px-3">
          Back to overview
        </a>
      </div>
    </div>
  );
}
