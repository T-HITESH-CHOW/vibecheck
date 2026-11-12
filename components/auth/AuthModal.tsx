"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useCallback, useEffect, useId, useRef, useState } from "react";
import { ArrowRight, Eye, EyeOff, LoaderCircle, X } from "lucide-react";

import { cn } from "@/lib/cn";
import { supabaseConfigured } from "@/lib/env";
import { safeNextPath } from "@/lib/safe-next";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

export type AuthMode = "signin" | "signup" | "forgot" | "sent-confirm" | "sent-reset";

const TITLES: Record<AuthMode, { title: string; description: string }> = {
  signin: {
    title: "Sign in",
    description: "Sessions are held in secure cookies and refreshed on every request.",
  },
  signup: {
    title: "Create your account",
    description:
      "One account can own a personal workspace and belong to any number of client workspaces.",
  },
  forgot: {
    title: "Reset your password",
    description: "We send a single-use link. VibeCheck never stores your password.",
  },
  "sent-confirm": {
    title: "Check your inbox",
    description: "Confirm the address, then sign in to continue where you left off.",
  },
  "sent-reset": {
    title: "Reset link sent",
    description: "If that address has an account, the link is on its way.",
  },
};

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function friendlyAuthError(message: string): string {
  switch (message) {
    case "Invalid login credentials":
      return "Email or password is incorrect.";
    case "Email not confirmed":
      return "Confirm your email address first — the link is in your inbox.";
    case "User already registered":
      return "That email already has an account. Sign in instead.";
    case "Password should be at least 6 characters.":
      return "Use at least 8 characters.";
    case "Email rate limit exceeded":
      return "Too many attempts. Wait a minute and try again.";
    case "Signups not allowed for this instance":
      return "This project has sign-ups disabled. Ask the owner to enable them in Supabase.";
    default:
      return message;
  }
}

function PasswordField({
  label,
  name,
  autoComplete,
  placeholder,
  value,
  onChange,
  minLength,
}: {
  label: string;
  name: string;
  autoComplete: string;
  placeholder?: string;
  value: string;
  onChange: (value: string) => void;
  minLength?: number;
}) {
  const [visible, setVisible] = useState(false);

  return (
    <label className="block">
      <span className="mono-sm mb-2 block text-ash">{label}</span>
      <span className="relative block">
        <input
          name={name}
          type={visible ? "text" : "password"}
          autoComplete={autoComplete}
          required
          minLength={minLength}
          value={value}
          onChange={(event) => onChange(event.target.value)}
          placeholder={placeholder}
          className="h-11 w-full border border-hairline bg-void pl-3 pr-11 font-mono text-[13px] text-fog outline-none transition-colors placeholder:text-ash focus:border-lavender/60"
        />
        <button
          type="button"
          onClick={() => setVisible((current) => !current)}
          aria-label={visible ? `Hide ${label.toLowerCase()}` : `Show ${label.toLowerCase()}`}
          aria-pressed={visible}
          className="absolute inset-y-0 right-0 flex w-11 items-center justify-center text-ash transition-colors hover:text-fog"
        >
          {visible ? (
            <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
          ) : (
            <Eye className="h-3.5 w-3.5" aria-hidden="true" />
          )}
        </button>
      </span>
    </label>
  );
}

export function AuthModal({
  open,
  initialMode = "signin",
  next,
  onClose,
  onAuthenticated,
}: {
  open: boolean;
  initialMode?: AuthMode;
  next?: string;
  onClose: () => void;
  onAuthenticated?: () => void;
}) {
  const router = useRouter();
  const pathname = usePathname();
  const dialogRef = useRef<HTMLDivElement>(null);
  const restoreFocusRef = useRef<HTMLElement | null>(null);
  const titleId = useId();
  const descriptionId = useId();

  const [mode, setMode] = useState<AuthMode>(initialMode);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const configured = supabaseConfigured();
  const destination = safeNextPath(next);

  const close = useCallback(() => {
    if (pending) return;
    onClose();
  }, [onClose, pending]);

  // Escape closes, body scroll is locked, and focus goes back to the trigger.
  useEffect(() => {
    if (!open) return;
    restoreFocusRef.current = document.activeElement as HTMLElement | null;

    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";

    const first = dialogRef.current?.querySelector<HTMLElement>(
      "input, button, a[href]",
    );
    window.setTimeout(() => first?.focus(), 0);

    return () => {
      document.body.style.overflow = previousOverflow;
      restoreFocusRef.current?.focus?.();
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        close();
        return;
      }
      if (event.key !== "Tab" || !dialogRef.current) return;

      const focusable = Array.from(
        dialogRef.current.querySelectorAll<HTMLElement>(
          'a[href], button:not([disabled]), input:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      ).filter((element) => element.offsetParent !== null);
      if (focusable.length === 0) return;

      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [close, open]);

  if (!open) return null;

  const finish = () => {
    onAuthenticated?.();
    // Stay put when the intended action lives on this page (the scan resumes in
    // place); otherwise continue to the destination the visitor asked for.
    if (destination && destination !== pathname) {
      router.push(destination);
      router.refresh();
    }
  };

  const switchMode = (target: AuthMode) => {
    setMode(target);
    setError(null);
    setNotice(null);
    setPassword("");
    setConfirm("");
  };

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;

    const cleanEmail = email.trim();
    if (!EMAIL_PATTERN.test(cleanEmail)) {
      setError("Enter a valid email address.");
      return;
    }

    if ((mode === "signin" || mode === "signup") && password.length < 8) {
      setError("Use at least 8 characters.");
      return;
    }
    if (mode === "signup" && password !== confirm) {
      setError("Passwords do not match.");
      return;
    }

    setPending(true);
    setError(null);
    setNotice(null);

    try {
      const supabase = getSupabaseBrowserClient();

      if (mode === "signin") {
        const { error: signInError } = await supabase.auth.signInWithPassword({
          email: cleanEmail,
          password,
        });
        if (signInError) {
          setError(friendlyAuthError(signInError.message));
          return;
        }
        finish();
        return;
      }

      if (mode === "signup") {
        const { data, error: signUpError } = await supabase.auth.signUp({
          email: cleanEmail,
          password,
          options: {
            emailRedirectTo: `${window.location.origin}/auth/callback?next=${encodeURIComponent(
              destination || pathname,
            )}`,
          },
        });
        if (signUpError) {
          setError(friendlyAuthError(signUpError.message));
          return;
        }
        if (!data.session) {
          setMode("sent-confirm");
          return;
        }
        finish();
        return;
      }

      if (mode === "forgot") {
        const { error: resetError } = await supabase.auth.resetPasswordForEmail(
          cleanEmail,
          {
            redirectTo: `${window.location.origin}/auth/callback?next=${encodeURIComponent(
              "/reset-password",
            )}`,
          },
        );
        if (resetError) {
          setError(friendlyAuthError(resetError.message));
          return;
        }
        setMode("sent-reset");
        return;
      }
    } catch (caught) {
      setError(
        caught instanceof Error ? caught.message : "Something went wrong. Try again.",
      );
    } finally {
      setPending(false);
    }
  }

  const copy = TITLES[mode];
  const showEmailForm = mode !== "sent-confirm" && mode !== "sent-reset";
  const showPassword = mode === "signin" || mode === "signup";

  return (
    <div
      className="fixed inset-0 z-[200] flex items-start justify-center overflow-y-auto bg-black/70 px-4 py-6 backdrop-blur-sm sm:items-center sm:py-10"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) close();
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={descriptionId}
        className="panel relative w-full max-w-md bg-abyss p-6 shadow-[0_24px_80px_rgba(0,0,0,0.65)] sm:p-7"
      >
        <button
          type="button"
          onClick={close}
          aria-label="Close sign-in dialog"
          className="absolute right-3 top-3 flex h-9 w-9 items-center justify-center text-ash transition-colors hover:text-fog focus-visible:outline focus-visible:outline-2 focus-visible:outline-lavender"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>

        <div className="pr-10">
          <p className="eyebrow-plain mb-2">VibeCheck account</p>
          <h2 id={titleId} className="display-sub text-fog">
            {copy.title}
          </h2>
          <p id={descriptionId} className="body-copy mt-2 text-[13px]">
            {copy.description}
          </p>
        </div>

        {!configured ? (
          <div className="mt-5 border border-lavender/25 bg-violet/10 p-4">
            <p className="mono-sm text-lavender">Authentication is not configured</p>
            <p className="body-copy mt-2 text-[12.5px]">
              This deployment is missing its Supabase keys, so no account can be
              created or signed in. Set{" "}
              <code className="font-mono text-[11.5px] text-fog">
                NEXT_PUBLIC_SUPABASE_URL
              </code>{" "}
              and{" "}
              <code className="font-mono text-[11.5px] text-fog">
                NEXT_PUBLIC_SUPABASE_ANON_KEY
              </code>{" "}
              and redeploy. The full-page form at{" "}
              <Link href="/login" className="text-lavender hover:underline">
                /login
              </Link>{" "}
              works once they are set.
            </p>
          </div>
        ) : null}

        {mode === "sent-confirm" ? (
          <p
            role="status"
            className="mt-5 border border-lavender/25 bg-violet/10 px-3 py-3 font-mono text-[11.5px] leading-relaxed text-lavender"
          >
            We sent a confirmation link to{" "}
            <span className="text-fog">{email.trim() || "your address"}</span>. Open
            it on this device, then come back — the action you started will be
            waiting.
          </p>
        ) : null}

        {mode === "sent-reset" ? (
          <p
            role="status"
            className="mt-5 border border-lavender/25 bg-violet/10 px-3 py-3 font-mono text-[11.5px] leading-relaxed text-lavender"
          >
            Follow the link in the email to choose a new password.
          </p>
        ) : null}

        {notice ? (
          <p className="mt-4 border border-lavender/25 bg-violet/10 px-3 py-2 font-mono text-[11.5px] leading-relaxed text-lavender">
            {notice}
          </p>
        ) : null}

        {error ? (
          <p
            role="alert"
            className="mt-4 border border-red-500/30 bg-red-500/10 px-3 py-2 font-mono text-[11.5px] leading-relaxed text-red-200"
          >
            {error}
          </p>
        ) : null}

        {showEmailForm ? (
          <form onSubmit={submit} className="mt-5 space-y-4" noValidate>
            <label className="block">
              <span className="mono-sm mb-2 block text-ash">Email</span>
              <input
                name="email"
                type="email"
                autoComplete="email"
                required
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                placeholder="you@company.com"
                className="h-11 w-full border border-hairline bg-void px-3 font-mono text-[13px] text-fog outline-none transition-colors placeholder:text-ash focus:border-lavender/60"
              />
            </label>

            {showPassword ? (
              <PasswordField
                label="Password"
                name="password"
                autoComplete={mode === "signup" ? "new-password" : "current-password"}
                placeholder={mode === "signup" ? "At least 8 characters" : "••••••••"}
                value={password}
                onChange={setPassword}
                minLength={8}
              />
            ) : null}

            {mode === "signup" ? (
              <PasswordField
                label="Confirm password"
                name="confirm"
                autoComplete="new-password"
                placeholder="Repeat password"
                value={confirm}
                onChange={setConfirm}
                minLength={8}
              />
            ) : null}

            <button
              type="submit"
              disabled={pending || !configured}
              aria-busy={pending}
              className={cn(
                "btn btn-primary w-full",
                (pending || !configured) && "cursor-not-allowed opacity-60",
              )}
            >
              {pending ? (
                <>
                  <LoaderCircle className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  Working…
                </>
              ) : mode === "signin" ? (
                <>
                  Sign in
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </>
              ) : mode === "signup" ? (
                <>
                  Create account
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </>
              ) : (
                <>
                  Send reset link
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </>
              )}
            </button>
          </form>
        ) : null}

        <div className="mt-5 space-y-2 border-t border-hairline pt-4">
          {mode === "signin" ? (
            <>
              <button
                type="button"
                onClick={() => switchMode("signup")}
                className="mono-sm block text-lavender transition-colors hover:text-fog"
              >
                New here? Create an account
              </button>
              <button
                type="button"
                onClick={() => switchMode("forgot")}
                className="mono-sm block text-ash transition-colors hover:text-fog"
              >
                Forgot your password?
              </button>
            </>
          ) : null}

          {mode === "signup" ? (
            <button
              type="button"
              onClick={() => switchMode("signin")}
              className="mono-sm block text-lavender transition-colors hover:text-fog"
            >
              Already registered? Sign in
            </button>
          ) : null}

          {mode === "forgot" ? (
            <button
              type="button"
              onClick={() => switchMode("signin")}
              className="mono-sm block text-lavender transition-colors hover:text-fog"
            >
              Back to sign in
            </button>
          ) : null}

          {mode === "sent-confirm" || mode === "sent-reset" ? (
            <button
              type="button"
              onClick={() => switchMode("signin")}
              className="mono-sm block text-lavender transition-colors hover:text-fog"
            >
              Back to sign in
            </button>
          ) : null}

          <Link
            href={`/login?next=${encodeURIComponent(destination || pathname)}`}
            className="mono-sm block text-ash transition-colors hover:text-fog"
          >
            Open the full-page form instead
          </Link>
        </div>
      </div>
    </div>
  );
}
