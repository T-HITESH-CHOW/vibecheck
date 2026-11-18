"use client";

import Link from "next/link";
import { ChevronDown } from "lucide-react";
import {
  useEffect,
  useRef,
  type KeyboardEvent as ReactKeyboardEvent,
} from "react";
import { cn } from "@/lib/cn";
import { usePillHover } from "@/lib/hooks/usePillHover";
import type { NavItem } from "@/components/navigation/nav-config";

type NavDropdownProps = {
  id: string;
  label: string;
  items: NavItem[];
  open: boolean;
  active: boolean;
  onToggle: () => void;
  onClose: () => void;
  isItemActive: (href: string) => boolean;
  /** Products and Solutions use the glass material; other menus stay opaque. */
  glass?: boolean;
};

/**
 * One dropdown in the desktop pill. The parent owns which menu is open, so
 * opening a second menu always closes the first.
 */
export function NavDropdown({
  id,
  label,
  items,
  open,
  active,
  onToggle,
  onClose,
  isItemActive,
  glass = false,
}: NavDropdownProps) {
  const triggerRef = useRef<HTMLButtonElement>(null);
  const hoverRef = usePillHover<HTMLButtonElement>();
  const menuRef = useRef<HTMLDivElement>(null);
  const itemRefs = useRef<Array<HTMLAnchorElement | null>>([]);
  const openedByKeyboard = useRef(false);
  const menuId = `${id}-menu`;

  useEffect(() => {
    if (!open) return;

    if (openedByKeyboard.current) itemRefs.current[0]?.focus();
    openedByKeyboard.current = false;

    const onPointerDown = (event: PointerEvent) => {
      const target = event.target as Node;
      if (triggerRef.current?.contains(target)) return;
      if (menuRef.current?.contains(target)) return;
      onClose();
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      onClose();
      triggerRef.current?.focus();
    };

    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open, onClose]);

  const onMenuKeyDown = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    const nodes = itemRefs.current.filter((node): node is HTMLAnchorElement => node !== null);
    if (nodes.length === 0) return;
    const index = nodes.indexOf(document.activeElement as HTMLAnchorElement);

    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const next =
        event.key === "ArrowDown"
          ? (index + 1) % nodes.length
          : (index - 1 + nodes.length) % nodes.length;
      nodes[next]?.focus();
    } else if (event.key === "Home") {
      event.preventDefault();
      nodes[0]?.focus();
    } else if (event.key === "End") {
      event.preventDefault();
      nodes[nodes.length - 1]?.focus();
    } else if (event.key === "Tab") {
      onClose();
    }
  };

  return (
    <li className="relative">
      <button
        ref={(node) => {
          triggerRef.current = node;
          hoverRef.current = node;
        }}
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={menuId}
        onClick={onToggle}
        onKeyDown={(event) => {
          if (event.key !== "ArrowDown") return;
          event.preventDefault();
          openedByKeyboard.current = true;
          if (!open) onToggle();
          else itemRefs.current[0]?.focus();
        }}
        className={cn(
          "flex items-center gap-1.5 rounded-full px-3 py-2 text-[12.5px] font-medium tracking-[-0.005em] transition-colors duration-200",
          open || active
            ? "bg-[rgba(112,43,255,0.2)] text-fog"
            : "text-muted hover:bg-white/[0.05] hover:text-fog",
        )}
      >
        {label}
        <ChevronDown
          className={cn(
            "h-3.5 w-3.5 text-ash transition-transform duration-200",
            open && "rotate-180 text-lavender",
          )}
          aria-hidden="true"
        />
      </button>

      {open && (
        <div className="absolute left-1/2 top-[calc(100%+12px)] z-[120] -translate-x-1/2">
          <div
            id={menuId}
            ref={menuRef}
            role="menu"
            aria-label={label}
            onKeyDown={onMenuKeyDown}
            className={cn(
              "nav-menu-in w-[358px] max-w-[calc(100vw-2rem)] rounded-2xl p-2",
              glass
                ? "glass-panel"
                : "border border-hairline bg-[rgba(11,10,18,0.98)] shadow-[0_28px_70px_-28px_rgba(0,0,0,0.95)] backdrop-blur-xl",
            )}
          >
            {items.map((item, index) => {
              const Icon = item.icon;
              return (
                <Link
                  key={item.href + item.label}
                  ref={(node) => {
                    itemRefs.current[index] = node;
                  }}
                  href={item.href}
                  role="menuitem"
                  tabIndex={-1}
                  aria-current={isItemActive(item.href) ? "page" : undefined}
                  onClick={onClose}
                  className={cn(
                    "group flex items-start gap-3 rounded-xl px-2.5 py-2.5 transition-colors duration-200 focus-visible:outline-none",
                    glass
                      ? "glass-item focus-visible:border-lavender/40"
                      : "hover:bg-[rgba(112,43,255,0.16)] focus-visible:bg-[rgba(112,43,255,0.16)]",
                  )}
                >
                  <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-hairline-soft bg-white/[0.03] text-lavender transition-colors duration-200 group-hover:border-lavender/30 group-hover:bg-[rgba(112,43,255,0.18)]">
                    <Icon className="h-4 w-4" aria-hidden="true" />
                  </span>
                  <span className="min-w-0">
                    <span className="block text-[13px] font-medium tracking-[-0.01em] text-fog">
                      {item.label}
                    </span>
                    <span className="mt-0.5 block text-[11.5px] leading-relaxed text-ash">
                      {item.description}
                    </span>
                  </span>
                </Link>
              );
            })}
          </div>
        </div>
      )}
    </li>
  );
}
