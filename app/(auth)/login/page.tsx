"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";

import { Alert, AuthCard, Field, Submit, useAsyncAction } from "@/components/auth/AuthCard";
import {
  callbackErrorMessage,
  friendlyAuthError,
  validateEmail,
} from "@/lib/auth/errors";
import { supabaseConfigProblem } from "@/lib/env";
import { safeNextPath } from "@/lib/safe-next";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

function LoginForm() {
  const router = useRouter();
  const params = useSearchParams();
  // Only an in-app path survives: `?next=//evil.test` would otherwise turn this
  // form into an open redirect after a successful sign-in.
  const next = safeNextPath(params.get("next"));
  const { pending, error, run } = useAsyncAction();
  const [localError, setLocalError] = useState<string | null>(null);

  const configProblem = supabaseConfigProblem();
  const linkError = callbackErrorMessage(params.get("error"));
  const shownError = localError ?? error ?? linkError;

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLocalError(null);

    if (configProblem) {
      setLocalError(configProblem);
      return;
    }

    const form = new FormData(event.currentTarget);
    const email = String(form.get("email") ?? "").trim();
    const password = String(form.get("password") ?? "");

    const emailProblem = validateEmail(email);
    if (emailProblem) {
      setLocalError(emailProblem);
      return;
    }
    if (!password) {
      setLocalError("Enter your password.");
      return;
    }

    await run(async () => {
      let supabase;
      try {
        supabase = getSupabaseBrowserClient();
      } catch (caught) {
        return caught instanceof Error ? caught.message : "Authentication is not configured.";
      }

      const { error: signInError } = await supabase.auth.signInWithPassword({
        email,
        password,
      });
      if (signInError) return friendlyAuthError(signInError.message);

      // The session cookie is written by the Supabase browser client, so a
      // plain client navigation is enough for the server to see it.
      router.replace(next);
      router.refresh();
      return null;
    });
  }

  return (
    <AuthCard
      title="Sign in"
      description="Use the account you registered with. Sessions are held in secure cookies and refreshed on every request."
      footer={
        <p className="mono-sm text-ash">
          No account?{" "}
          <Link href="/register" className="text-lavender hover:text-fog">
            Create one
          </Link>
        </p>
      }
    >
      <form onSubmit={onSubmit} className="space-y-4">
        {shownError ? <Alert>{shownError}</Alert> : null}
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
          autoComplete="current-password"
          required
          placeholder="••••••••"
        />
        <Submit pending={pending}>Sign in</Submit>
      </form>
      <p className="mt-4 text-center">
        <Link
          href="/forgot-password"
          className="mono-sm text-ash transition-colors hover:text-fog"
        >
          Forgot your password?
        </Link>
      </p>
    </AuthCard>
  );
}

export default function LoginPage() {
  return (
    <Suspense fallback={<div className="panel h-72 animate-pulse" />}>
      <LoginForm />
    </Suspense>
  );
}
