"use client";

import { useEffect, useRef } from "react";

/**
 * Pill hover micro-animation.
 *
 * GSAP is imported on first interaction rather than at module load, so the
 * marketing bundle does not grow for visitors who never hover. The tween and
 * every listener are removed on unmount, and the animation is skipped entirely
 * under prefers-reduced-motion (CSS transitions still provide feedback).
 */
export function usePillHover<T extends HTMLElement>() {
  const ref = useRef<T>(null);

  useEffect(() => {
    const element = ref.current;
    if (!element) return;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

    let disposed = false;
    let cleanup: (() => void) | null = null;

    const attach = async () => {
      const module = await import("gsap");
      if (disposed) return;
      const gsap = module.gsap ?? module.default;

      const to = (values: Record<string, number>) =>
        gsap.to(element, {
          ...values,
          duration: 0.2,
          ease: "power2.out",
          overwrite: "auto",
        });

      const enter = () => to({ scale: 1.04, y: -1 });
      const leave = () => to({ scale: 1, y: 0 });

      element.addEventListener("pointerenter", enter);
      element.addEventListener("pointerleave", leave);
      element.addEventListener("focus", enter);
      element.addEventListener("blur", leave);

      cleanup = () => {
        element.removeEventListener("pointerenter", enter);
        element.removeEventListener("pointerleave", leave);
        element.removeEventListener("focus", enter);
        element.removeEventListener("blur", leave);
        gsap.set(element, { clearProps: "transform" });
      };
    };

    void attach();

    return () => {
      disposed = true;
      cleanup?.();
    };
  }, []);

  return ref;
}
