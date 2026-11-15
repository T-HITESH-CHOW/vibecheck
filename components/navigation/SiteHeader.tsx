"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import { ArrowUpRight, ChevronDown, Globe, Menu, X } from "lucide-react";
import { useAuthDialog } from "@/components/auth/AuthDialogProvider";
import { VibeCheckLogo } from "@/components/brand/VibeCheckLogo";
import { NavDropdown } from "@/components/navigation/NavDropdown";
import { navLinks, navMenus } from "@/components/navigation/nav-config";
import { cn } from "@/lib/cn";
import { supabaseConfigured } from "@/lib/env";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

/**
 * Public site header: logo, one rounded navigation pill, then the account and
 * conversion actions. All three areas share a single row at desktop widths and
 * collapse into the drawer below `xl`.
 */
export function SiteHeader() {
  const pathname = usePathname();
  const { openAuth } = useAuthDialog();
  const [menuOpen, setMenuOpen] = useState<string | null>(null);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drawerSection, setDrawerSection] = useState<string | null>(null);
  const [scrolled, setScrolled] = useState(false);
  const [signedIn, setSignedIn] = useState(false);
  const toggleRef = useRef<HTMLButtonElement>(null);
  const drawerRef = useRef<HTMLDivElement>(null);

  const closeMenu = useCallback(() => setMenuOpen(null), []);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 12);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  useEffect(() => {
    setMenuOpen(null);
    setDrawerOpen(false);
    setDrawerSection(null);
  }, [pathname]);

  // The public header reflects the real session, so a returning visitor sees
  // "Open console" instead of being asked to sign in again.
  useEffect(() => {
    if (!supabaseConfigured()) return;
    let active = true;
    const supabase = getSupabaseBrowserClient();

    void supabase.auth.getSession().then(({ data }) => {
      if (active) setSignedIn(Boolean(data.session));
    });

    const { data: subscription } = supabase.auth.onAuthStateChange((_event, session) =>
      setSignedIn(Boolean(session)),
    );

    return () => {
      active = false;
      subscription.subscription.unsubscribe();
    };
  }, []);

  useEffect(() => {
    if (!drawerOpen) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      setDrawerOpen(false);
      toggleRef.current?.focus();
    };
    document.addEventListener("keydown", onKey);
    const previous = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.removeEventListener("keydown", onKey);
      document.body.style.overflow = previous;
    };
  }, [drawerOpen]);

  const isActive = (href: string) => {
    const [path] = href.split("#");
    if (path === "/") return pathname === "/";
    return pathname === path || pathname.startsWith(`${path}/`);
  };

  const openSignIn = () => openAuth({ next: "/app" });

  return (
    <header
      className={cn(
        "fixed inset-x-0 top-0 z-[100] border-b transition-colors duration-500",
        scrolled || drawerOpen
          ? "border-hairline bg-[rgba(8,8,13,0.84)] backdrop-blur-xl"
          : "border-hairline-soft bg-[rgba(8,8,13,0.5)] backdrop-blur-md",
      )}
    >
      <div className="shell flex h-[72px] items-center gap-4">
        <Link
          href="/"
          aria-label="VibeCheck home"
          onClick={() => setDrawerOpen(false)}
          className="group flex shrink-0 items-center transition-opacity duration-200 hover:opacity-80"
        >
          <VibeCheckLogo size="md" />
        </Link>

        {/* ---------- Desktop navigation pill ---------- */}
        <nav aria-label="Primary" className="hidden min-w-0 flex-1 justify-center xl:flex">
          <ul className="flex items-center gap-0.5 rounded-full border border-hairline bg-[rgba(17,16,26,0.72)] p-1.5 shadow-[inset_0_1px_0_rgba(255,255,255,0.05),0_20px_44px_-36px_rgba(0,0,0,0.9)] backdrop-blur-xl">
            {navMenus.map((menu) => (
              <NavDropdown
                key={menu.id}
                id={menu.id}
                label={menu.label}
                items={menu.items}
                open={menuOpen === menu.id}
                active={menu.items.some((item) => isActive(item.href))}
                onToggle={() =>
                  setMenuOpen((current) => (current === menu.id ? null : menu.id))
                }
                onClose={closeMenu}
                isItemActive={isActive}
              />
            ))}
            {navLinks.map((link) => (
              <li key={link.href + link.label}>
                <Link
                  href={link.href}
                  aria-current={isActive(link.href) ? "page" : undefined}
                  className={cn(
                    "flex items-center rounded-full px-3 py-2 text-[12.5px] font-medium tracking-[-0.005em] transition-colors duration-200",
                    isActive(link.href)
                      ? "bg-[rgba(112,43,255,0.2)] text-fog"
                      : "text-muted hover:bg-white/[0.05] hover:text-fog",
                  )}
                >
                  {link.label}
                </Link>
              </li>
            ))}
          </ul>
        </nav>

        {/* ---------- Desktop actions ---------- */}
        <div className="hidden shrink-0 items-center gap-1.5 xl:flex">
          <span
            className="flex items-center gap-1.5 px-2 font-mono text-[10px] uppercase tracking-[0.16em] text-ash"
            aria-label="Language: English"
            title="English"
          >
            <Globe className="h-3.5 w-3.5" aria-hidden="true" />
            EN
          </span>
          {signedIn ? (
            <Link
              href="/app"
              className="rounded-full px-3 py-2 text-[12.5px] font-medium text-muted transition-colors duration-200 hover:bg-white/[0.05] hover:text-fog"
            >
              Open console
            </Link>
          ) : (
            <button
              type="button"
              onClick={openSignIn}
              className="rounded-full px-3 py-2 text-[12.5px] font-medium text-muted transition-colors duration-200 hover:bg-white/[0.05] hover:text-fog"
            >
              Login
            </button>
          )}
          <Link
            href="/about#early-access"
            className="btn btn-primary group h-9 rounded-full border border-lavender/25 px-4 text-[10.5px] transition-[transform,box-shadow,background-color] hover:-translate-y-px hover:shadow-[inset_0_1px_0_rgba(255,255,255,0.2),0_14px_36px_-14px_rgba(151,79,255,0.85)]"
          >
            Start for Free
            <ArrowUpRight
              className="h-3.5 w-3.5 transition-transform duration-200 group-hover:-translate-y-0.5 group-hover:translate-x-0.5"
              aria-hidden="true"
            />
          </Link>
        </div>

        {/* ---------- Compact actions + drawer toggle ---------- */}
        <div className="ml-auto flex items-center gap-2 xl:hidden">
          <Link
            href="/about#early-access"
            className="btn btn-primary hidden h-9 rounded-full px-4 text-[10px] sm:inline-flex"
          >
            Start for Free
          </Link>
          <button
            ref={toggleRef}
            type="button"
            onClick={() => setDrawerOpen((value) => !value)}
            aria-expanded={drawerOpen}
            aria-controls="mobile-nav"
            aria-label={drawerOpen ? "Close menu" : "Open menu"}
            className="flex h-10 w-10 items-center justify-center rounded-full border border-hairline text-fog transition-colors duration-200 hover:border-lavender/40 hover:bg-white/[0.04]"
          >
            {drawerOpen ? <X className="h-4.5 w-4.5" /> : <Menu className="h-4.5 w-4.5" />}
          </button>
        </div>
      </div>

      {/* ---------- Drawer ---------- */}
      <div
        id="mobile-nav"
        ref={drawerRef}
        hidden={!drawerOpen}
        className="xl:hidden"
      >
        <div className="h-[calc(100dvh-72px)] overflow-y-auto border-t border-hairline bg-[rgba(8,8,13,0.98)]">
          <nav aria-label="Mobile" className="shell py-5">
            <ul className="flex flex-col gap-1">
              {navMenus.map((menu) => {
                const expanded = drawerSection === menu.id;
                return (
                  <li key={menu.id} className="border-b border-hairline-soft">
                    <button
                      type="button"
                      aria-expanded={expanded}
                      aria-controls={`drawer-${menu.id}`}
                      onClick={() =>
                        setDrawerSection((current) => (current === menu.id ? null : menu.id))
                      }
                      className="flex w-full items-center justify-between gap-4 py-3.5 text-left"
                    >
                      <span className="font-display text-[19px] tracking-[-0.03em] text-fog">
                        {menu.label}
                      </span>
                      <ChevronDown
                        className={cn(
                          "h-4 w-4 text-ash transition-transform duration-200",
                          expanded && "rotate-180 text-lavender",
                        )}
                        aria-hidden="true"
                      />
                    </button>
                    <div
                      id={`drawer-${menu.id}`}
                      hidden={!expanded}
                      className="flex flex-col gap-0.5 pb-3"
                    >
                      {menu.items.map((item) => {
                        const Icon = item.icon;
                        return (
                          <Link
                            key={item.href + item.label}
                            href={item.href}
                            onClick={() => setDrawerOpen(false)}
                            aria-current={isActive(item.href) ? "page" : undefined}
                            className="flex items-start gap-3 rounded-xl px-2 py-2.5 transition-colors hover:bg-white/[0.04]"
                          >
                            <span className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-hairline-soft text-lavender">
                              <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                            </span>
                            <span>
                              <span className="block text-[13.5px] text-fog">{item.label}</span>
                              <span className="mt-0.5 block text-[11.5px] leading-relaxed text-ash">
                                {item.description}
                              </span>
                            </span>
                          </Link>
                        );
                      })}
                    </div>
                  </li>
                );
              })}
              {navLinks.map((link) => (
                <li key={link.href + link.label} className="border-b border-hairline-soft">
                  <Link
                    href={link.href}
                    onClick={() => setDrawerOpen(false)}
                    aria-current={isActive(link.href) ? "page" : undefined}
                    className="flex items-center justify-between py-3.5"
                  >
                    <span
                      className={cn(
                        "font-display text-[19px] tracking-[-0.03em]",
                        isActive(link.href) ? "text-lavender" : "text-fog",
                      )}
                    >
                      {link.label}
                    </span>
                    <ArrowUpRight className="h-4 w-4 text-ash" aria-hidden="true" />
                  </Link>
                </li>
              ))}
            </ul>

            <div className="mt-5 flex flex-col gap-2">
              <button
                type="button"
                onClick={() => {
                  setDrawerOpen(false);
                  if (signedIn) {
                    window.location.assign("/app");
                    return;
                  }
                  openSignIn();
                }}
                className="btn btn-outline w-full rounded-full"
              >
                {signedIn ? "Open console" : "Login"}
              </button>
              <Link
                href="/about#early-access"
                onClick={() => setDrawerOpen(false)}
                className="btn btn-primary w-full rounded-full"
              >
                Start for Free
                <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
              </Link>
            </div>

            <p className="mono-sm mt-4 flex items-center justify-center gap-2 text-ash">
              <Globe className="h-3 w-3" aria-hidden="true" />
              EN · Private development
            </p>
          </nav>
        </div>
      </div>
    </header>
  );
}
