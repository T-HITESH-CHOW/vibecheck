"use client";

import { useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";

type AllowanceState = {
  limit: number;
  used: number;
  remaining: number;
  locked: boolean;
  /** Database timestamp: the next midnight IST, when the allowance resets. */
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
 * Free plan allowance: three scans per account per calendar day in Asia/Kolkata,
 * restored at 00:00 IST.
 *
 * The numbers come from the database. The ticker only renders the remaining time
 * until the reset: it measures against the server timestamp that accompanied the
 * state, so a wrong machine clock does not change the answer. When the reset
 * passes, the card asks the server for a fresh state instead of granting scans
 * locally. Nothing stored — reports, findings, projects, evidence — is hidden
 * when the allowance is used.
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
    // One tick per second is enough for a countdown and cheap for a single card.
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  const remainingMs = Number.isFinite(resetAt)
    ? resetAt - (now + skew)
    : Number.NaN;

  useEffect(() => {
    if (refreshed.current) return;
    if (!Number.isFinite(resetAt)) return;
    const ms = resetAt - (Date.now() + skew);
    if (ms <= 0) {
      refreshed.current = true;
      // The server re-evaluates with its own clock; nothing is unlocked here.
      router.refresh();
    }
  }, [resetAt, skew, router]);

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
            Daily scans:{" "}
            <span className={locked ? "text-amber-200" : "text-lavender"}>
              {state.used} / {state.limit} used
            </span>
          </h2>
          <p className="mt-1 font-mono text-[11px] text-ash">
            Scans remaining: {state.remaining}
          </p>
        </div>
        <span
          className={
            locked
              ? "mono-sm border border-amber-400/30 bg-amber-400/10 px-2 py-1 text-amber-200"
              : "mono-sm border border-lavender/30 bg-violet/15 px-2 py-1 text-lavender"
          }
        >
          {locked ? "Daily limit reached" : "Available"}
        </span>
      </div>

      <div
        className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-white/5"
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={state.limit}
        aria-valuenow={state.remaining}
        aria-label={`${state.used} of ${state.limit} free scans used today`}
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
          <p className="text-[13px] text-fog">
            You&apos;ve used all {state.limit} free scans for today.
          </p>
          <p className="font-mono text-[11px] text-ash">
            Your next {state.limit} scans become available at midnight IST
            {Number.isFinite(remainingMs) && remainingMs > 0 ? (
              <>
                {" "}
                — in <span className="text-lavender">{windowLabel(remainingMs)}</span>.
              </>
            ) : (
              <> — this page will refresh when the new day starts.</>
            )}
          </p>
          <p className="font-mono text-[10px] text-ash">
            Every report, finding, project and piece of evidence stays readable
            while scans are paused.
          </p>
        </div>
      ) : (
        <div className="mt-3 space-y-1">
          <p className="font-mono text-[10.5px] text-ash">
            Three free scans per account each day. Unused scans do not carry over.
          </p>
          <p className="font-mono text-[10px] text-ash">
            Reset at midnight IST
            {Number.isFinite(remainingMs) && remainingMs > 0
              ? ` — in ${windowLabel(remainingMs)}.`
              : "."}
          </p>
        </div>
      )}
    </section>
  );
}
