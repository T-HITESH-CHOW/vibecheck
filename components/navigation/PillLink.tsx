"use client";

import Link from "next/link";

import { cn } from "@/lib/cn";
import { usePillHover } from "@/lib/hooks/usePillHover";

/** A plain pill link used in the desktop navigation. */
export function PillLink({
  href,
  label,
  active,
}: {
  href: string;
  label: string;
  active: boolean;
}) {
  const ref = usePillHover<HTMLAnchorElement>();

  return (
    <Link
      ref={ref}
      href={href}
      aria-current={active ? "page" : undefined}
      className={cn(
        "flex items-center rounded-full px-3 py-2 text-[12.5px] font-medium tracking-[-0.005em] transition-colors duration-200",
        active
          ? "bg-[rgba(112,43,255,0.2)] text-fog"
          : "text-muted hover:bg-white/[0.05] hover:text-fog",
      )}
    >
      {label}
    </Link>
  );
}
