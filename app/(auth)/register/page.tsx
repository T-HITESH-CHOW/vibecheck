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
import {
  callbackErrorMessage,
  friendlyAuthError,
  isDuplicateSignup,
  validateEmail,
  validatePassword,
} from "@/lib/auth/errors";
import { supabaseConfigProblem } from "@/lib/env";
import { safeNextPath } from "@/lib/safe-next";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

function RegisterForm() {
  const router = useRouter();
  const params = useSearchParams();
  const next = safeNextPath(params.get("next"));
  const { pending, error, run } = useAsyncAction();
  const [emailSent, setEmailSent] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const configProblem = supabaseConfigProblem();
  const linkError = callbackErrorMessage(params.get("error"));
  const shownError = localError ?? error ?? linkError;

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLocalError(null);
    setEmailSent(false);

    if (configProblem) {
      setLocalError(configProblem);
      return;
    }

    const form = new FormData(event.currentTarget);
    const email = String(form.get("email") ?? "").trim();
    const password = String(form.get("password") ?? "");
    const confirm = String(form.get("confirm") ?? "");

    const emailProblem = validateEmail(email);
    if (emailProblem) {
      setLocalError(emailProblem);
      return;
    }
    const passwordProblem = validatePassword(password);
    if (passwordProblem) {
      setLocalError(passwordProblem);
      return;
    }
    if (password !== confirm) {
      setLocalError("Passwords do not match.");
      return;
    }

    await run(async () => {
      let supabase;
      try {
        supabase = getSupabaseBrowserClient();
      } catch (caught) {
        return caught instanceof Error ? caught.message : "Authentication is not configured.";
      }

      const { data, error: signUpError } = await supabase.auth.signUp({
        email,
        password,
        options: {
          // The confirmation link returns to the page the visitor was on, not
          // always the dashboard. The callback route also accepts token_hash,
          // so a link opened on another device still completes.
          emailRedirectTo: `${window.location.origin}/auth/callback?next=${encodeURIComponent(next)}`,
        },
      });
      if (signUpError) return friendlyAuthError(signUpError.message);

      if (isDuplicateSignup(data.user)) {
        return "That email already has an account. Sign in instead.";
      }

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
