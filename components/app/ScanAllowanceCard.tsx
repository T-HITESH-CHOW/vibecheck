"use client";

import { useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";

type AllowanceState = {
  limit: number;
  used: number;
  remaining: number;
  locked: boolean;
  /** Database timestamp: when the next allowance unlocks. */
  resetAt: string | null;
  /** Database timestamp: the clock the countdown is measured against. */
  serverTime: string | null;
};

function windowLabel(ms: number): string {
  if (ms <= 0) return "under a minute";
  const seconds = Math.floor(ms / 1000);
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  if (hours && minutes) return `${hours}h ${minutes}m`;
  if (hours) return `${hours}h`;
  if (minutes) return `${minutes}m`;
  return `${seconds}s`;
}

/**
 * Free plan allowance.
 *
 * The numbers come from the database. The ticker only renders the remaining
 * window: it measures against the server timestamp that accompanied the state,
 * so a wrong machine clock does not change the answer. When the window ends the
 * card asks the server for a fresh state instead of granting scans locally.
 */
export function ScanAllowanceCard({
  state,
  error,
}: {
  state: AllowanceState | null;
  error: string | null;
}) {
  const router = useRouter();
  const [now, setNow] = useState(() => Date.now());
  const refreshed = useRef(false);
  const receivedAt = useRef(Date.now());

  const locked = Boolean(state?.locked);
  const resetAt = state?.resetAt ? Date.parse(state.resetAt) : NaN;
  const serverAt = state?.serverTime ? Date.parse(state.serverTime) : NaN;
  // Difference between the database clock and this machine, measured when the
  // state arrived. Countdowns are then anchored to database time, not the
  // browser's wall clock.
  const skew = Number.isFinite(serverAt) ? serverAt - receivedAt.current : 0;

  useEffect(() => {
    if (!locked) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [locked]);

  const remainingMs = Number.isFinite(resetAt)
    ? resetAt - (now + skew)
    : Number.NaN;

  useEffect(() => {
    if (!locked || refreshed.current) return;
    if (!Number.isFinite(resetAt)) return;
    const ms = resetAt - (Date.now() + skew);
    if (ms <= 0) {
      refreshed.current = true;
      // The server re-evaluates with its own clock; nothing is unlocked here.
      router.refresh();
    }
  }, [locked, now, resetAt, skew, router]);

  if (error || !state) {
    return (
      <section
        aria-labelledby="scan-allowance-heading"
        className="mb-5 panel border-amber-400/25 p-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <p className="mono-sm text-ash">Free plan</p>
            <h2 id="scan-allowance-heading" className="mt-1 text-[13.5px] text-fog">
              Scan allowance unavailable
            </h2>
          </div>
          <span className="mono-sm border border-amber-400/30 bg-amber-400/10 px-2 py-1 text-amber-200">
            Not provisioned
          </span>
        </div>
        <p className="mt-2 font-mono text-[10.5px] leading-relaxed text-ash">
          {error ??
            "The scan counter could not be read. Scanning stays blocked until the database migration is applied."}
        </p>
      </section>
    );
  }

  const percent = Math.min(
    Math.max((state.remaining / state.limit) * 100, 0),
    100,
  );

  return (
    <section
      aria-labelledby="scan-allowance-heading"
      className="mb-5 panel p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="mono-sm text-ash">Free plan</p>
          <h2
            id="scan-allowance-heading"
            className="mt-1 font-display text-[17px] tracking-[-0.02em] text-fog"
          >
            Scans remaining:{" "}
            <span className={locked ? "text-amber-200" : "text-lavender"}>
              {state.remaining} / {state.limit}
            </span>
          </h2>
        </div>
        <span
          className={
            locked
              ? "mono-sm border border-amber-400/30 bg-amber-400/10 px-2 py-1 text-amber-200"
              : "mono-sm border border-lavender/30 bg-violet/15 px-2 py-1 text-lavender"
          }
        >
          {locked ? "Locked" : "Available"}
        </span>
      </div>

      <div
        className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-white/5"
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={state.limit}
        aria-valuenow={state.remaining}
        aria-label={`${state.remaining} of ${state.limit} free scans remaining`}
      >
        <div
          className={
            locked
              ? "h-full bg-amber-300/70 transition-[width] duration-500"
              : "h-full bg-lavender transition-[width] duration-500"
          }
          style={{ width: `${percent}%` }}
        />
      </div>

      {locked ? (
        <div className="mt-3 space-y-1">
          <p className="text-[13px] text-fog">Your free scans are used.</p>
          <p className="font-mono text-[11px] text-ash">
            {Number.isFinite(remainingMs) && remainingMs > 0 ? (
              <>
                Your next {state.limit} scans will be available in{" "}
                <span className="text-lavender">{windowLabel(remainingMs)}</span>.
              </>
            ) : (
              <>Your next allowance is being restored — this page will refresh.</>
            )}
          </p>
          <p className="font-mono text-[10px] text-ash">
            Every report, finding, project and piece of evidence stays readable
            while scanning is locked.
          </p>
        </div>
      ) : (
        <p className="mt-3 font-mono text-[10.5px] text-ash">
          Three free scans per account. Each accepted assessment uses one,
          whether it starts from a URL, a ZIP archive or a GitHub repository.
        </p>
      )}
    </section>
  );
}
