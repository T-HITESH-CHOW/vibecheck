"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";

import {
  Alert,
  AuthCard,
  Field,
  Notice,
  Submit,
  useAsyncAction,
} from "@/components/auth/AuthCard";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

/** Only relative in-app paths: an absolute value here would be an open redirect. */
function safeNext(raw: string | null): string {
  if (!raw) return "/app";
  return raw.startsWith("/") && !raw.startsWith("//") ? raw : "/app";
}

function RegisterForm() {
  const router = useRouter();
  const params = useSearchParams();
  const next = safeNext(params.get("next"));
  const { pending, error, run } = useAsyncAction();
  const [emailSent, setEmailSent] = useState(false);

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const email = String(form.get("email") ?? "").trim();
    const password = String(form.get("password") ?? "");
    const confirm = String(form.get("confirm") ?? "");

    if (password !== confirm) {
      setEmailSent(false);
      return void run(async () => "Passwords do not match.");
    }
    if (password.length < 8) {
      return void run(async () => "Use at least 8 characters.");
    }

    await run(async () => {
      const supabase = getSupabaseBrowserClient();
      const { data, error: signUpError } = await supabase.auth.signUp({
        email,
        password,
        options: {
          // The confirmation link returns to the page the visitor was on, not
          // always the dashboard.
          emailRedirectTo: `${window.location.origin}/auth/callback?next=${encodeURIComponent(next)}`,
        },
      });
      if (signUpError) return signUpError.message;

      if (!data.session) {
        // Confirmation is required: the callback route finishes the journey.
        setEmailSent(true);
        return null;
      }

      // Confirmation is disabled on this project: there is already a session,
      // so go where the visitor was headed instead of leaving them here.
      router.replace(next);
      router.refresh();
      return null;
    });
  }

  return (
    <AuthCard
      title="Create your account"
      description="One account can own a personal workspace and belong to any number of client workspaces."
      footer={
        <p className="mono-sm text-ash">
          Already registered?{" "}
          <Link
            href={`/login?next=${encodeURIComponent(next)}`}
            className="text-lavender hover:text-fog"
          >
            Sign in
          </Link>
        </p>
      }
    >
      {emailSent ? (
        <Notice>
          Check your inbox for the confirmation link. Your workspace is created
          the first time you sign in.
        </Notice>
      ) : null}
      <form onSubmit={onSubmit} className="space-y-4">
        {error ? <Alert>{error}</Alert> : null}
        <Field
          label="Email"
          name="email"
          type="email"
          autoComplete="email"
          required
          placeholder="you@company.com"
        />
        <Field
          label="Password"
          name="password"
          type="password"
          autoComplete="new-password"
          minLength={8}
          required
          placeholder="At least 8 characters"
        />
        <Field
          label="Confirm password"
          name="confirm"
          type="password"
          autoComplete="new-password"
          minLength={8}
          required
          placeholder="Repeat password"
        />
        <Submit pending={pending}>Create account</Submit>
      </form>
      {next !== "/app" ? (
        <p className="mono-sm mt-4 text-ash">
          You will return to the page you started from after signing in.
        </p>
      ) : null}
    </AuthCard>
  );
}

export default function RegisterPage() {
  return (
    <Suspense fallback={<div className="panel h-72 animate-pulse" />}>
      <RegisterForm />
    </Suspense>
  );
}
