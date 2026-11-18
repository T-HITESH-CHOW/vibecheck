"use client";

import Link from "next/link";
import { useEffect, useRef } from "react";
import type { LucideIcon } from "lucide-react";

import { cn } from "@/lib/cn";

export type BentoCard = {
  id: string;
  eyebrow: string;
  title: string;
  description: string;
  icon: LucideIcon;
  href?: string;
  /** Honest readiness label, rendered as-is. */
  status: string;
  statusTone: "live" | "dev" | "planned";
  /** Wider cell on large screens. */
  wide?: boolean;
};

const TONES: Record<BentoCard["statusTone"], string> = {
  live: "border-[rgba(151,79,255,0.38)] bg-[rgba(112,43,255,0.1)] text-[#b7a4ff]",
  dev: "border-[rgba(201,181,255,0.26)] bg-[rgba(201,181,255,0.05)] text-lavender",
  planned: "border-white/[0.08] text-ash",
};

/**
 * MagicBento — data-driven capability grid.
 *
 * Interaction is one container-level pointer listener (rAF-throttled) that
 * writes CSS variables; React never re-renders per frame. Tilt and spotlight
 * are disabled for coarse pointers and prefers-reduced-motion, and the listener
 * is removed on unmount. Cards are real links when `href` exists, so the grid
 * stays keyboard- and screen-reader-friendly.
 */
export function MagicBento({
  cards,
  className,
}: {
  cards: BentoCard[];
  className?: string;
}) {
  const gridRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const grid = gridRef.current;
    if (!grid) return;

    const finePointer = window.matchMedia("(pointer: fine)");
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
    let frame = 0;
    let current: HTMLElement | null = null;

    const clamp01 = (value: number) => Math.min(1, Math.max(0, value));

    const reset = (card: HTMLElement | null) => {
      if (!card) return;
      card.style.setProperty("--tilt-x", "0deg");
      card.style.setProperty("--tilt-y", "0deg");
      card.style.setProperty("--spot-x", "50%");
      card.style.setProperty("--spot-y", "0%");
    };

    const onMove = (event: PointerEvent) => {
      if (event.pointerType !== "mouse") return;
      const target =
        event.target instanceof Element
          ? event.target.closest<HTMLElement>("[data-bento-card]")
          : null;

      if (current && current !== target) reset(current);
      current = target;
      if (!target || frame) return;

      const { clientX, clientY } = event;
      frame = window.requestAnimationFrame(() => {
        frame = 0;
        const rect = target.getBoundingClientRect();
        if (!rect.width || !rect.height) return;
        // Clamp: a sample taken after the page moved must never produce an
        // extreme tilt or a spotlight far outside the card.
        const x = clamp01((clientX - rect.left) / rect.width);
        const y = clamp01((clientY - rect.top) / rect.height);
        target.style.setProperty("--tilt-x", `${(0.5 - y) * 4}deg`);
        target.style.setProperty("--tilt-y", `${(x - 0.5) * 4}deg`);
        target.style.setProperty("--spot-x", `${x * 100}%`);
        target.style.setProperty("--spot-y", `${y * 100}%`);
      });
    };

    const onLeave = () => {
      reset(current);
      current = null;
    };

    const enabled = () => finePointer.matches && !reduced.matches;

    const attach = () => {
      if (!enabled()) return;
      grid.addEventListener("pointermove", onMove, { passive: true });
      grid.addEventListener("pointerleave", onLeave);
      // Scrolling moves the card under a stationary cursor; drop the tilt.
      window.addEventListener("scroll", onLeave, { passive: true });
    };
    const detach = () => {
      grid.removeEventListener("pointermove", onMove);
      grid.removeEventListener("pointerleave", onLeave);
      window.removeEventListener("scroll", onLeave);
      if (frame) window.cancelAnimationFrame(frame);
      frame = 0;
      onLeave();
    };

    attach();
    const onChange = () => {
      detach();
      attach();
    };
    finePointer.addEventListener("change", onChange);
    reduced.addEventListener("change", onChange);

    return () => {
      detach();
      finePointer.removeEventListener("change", onChange);
      reduced.removeEventListener("change", onChange);
    };
  }, []);

  return (
    <div ref={gridRef} className={cn("bento-grid", className)}>
      {cards.map((card) => {
        const Icon = card.icon;
        const body = (
          <>
            <div className="relative z-10 flex items-start justify-between gap-4">
              <span className="flex h-10 w-10 items-center justify-center rounded-xl border border-hairline-soft bg-white/[0.04] text-lavender transition-colors duration-300 group-hover:border-lavender/35 group-hover:bg-[rgba(112,43,255,0.18)] group-hover:text-fog">
                <Icon className="h-[18px] w-[18px]" aria-hidden="true" />
              </span>
              <span
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-full border px-2 py-1 font-mono text-[9px] uppercase tracking-[0.16em]",
                  TONES[card.statusTone],
                )}
              >
                <span className="h-1 w-1 rounded-full bg-current" aria-hidden="true" />
                {card.status}
              </span>
            </div>

            <p className="relative z-10 mt-6 font-mono text-[9.5px] uppercase tracking-[0.18em] text-ash">
              {card.eyebrow}
            </p>
            <h3 className="relative z-10 mt-2 font-display text-[19px] tracking-[-0.02em] text-fog">
              {card.title}
            </h3>
            <p className="relative z-10 mt-2 text-[12.5px] leading-relaxed text-muted">
              {card.description}
            </p>
          </>
        );

        const shell = cn(
          "bento-card glass-item group relative flex h-full flex-col rounded-[18px] p-5 outline-none sm:p-6",
          card.wide && "bento-span-2",
        );

        return card.href ? (
          <Link
            key={card.id}
            href={card.href}
            data-bento-card=""
            className={cn(shell, "focus-visible:ring-2 focus-visible:ring-lavender/60")}
          >
            {body}
          </Link>
        ) : (
          <div key={card.id} data-bento-card="" className={shell} tabIndex={0}>
            {body}
          </div>
        );
      })}
    </div>
  );
}
