"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import {
  Alert,
  AuthCard,
  Field,
  Submit,
  useAsyncAction,
} from "@/components/auth/AuthCard";
import { friendlyAuthError, validatePassword } from "@/lib/auth/errors";
import { supabaseConfigProblem } from "@/lib/env";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

export default function ResetPasswordPage() {
  const router = useRouter();
  const { pending, error, run } = useAsyncAction();
  const [localError, setLocalError] = useState<string | null>(null);
  const configProblem = supabaseConfigProblem();

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLocalError(null);

    if (configProblem) {
      setLocalError(configProblem);
      return;
    }

    const form = new FormData(event.currentTarget);
    const password = String(form.get("password") ?? "");
    const confirm = String(form.get("confirm") ?? "");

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

      // The recovery link exchanges its code for a session in /auth/callback,
      // so reaching this page without one means the link has already been used
      // or has expired.
      const { data } = await supabase.auth.getSession();
      if (!data.session) {
        return "This reset link has expired. Request a new one.";
      }

      const { error: updateError } = await supabase.auth.updateUser({
        password,
      });
      if (updateError) return friendlyAuthError(updateError.message);

      router.replace("/app");
      router.refresh();
      return null;
    });
  }

  return (
    <AuthCard
      title="Choose a new password"
      description="You arrived here from a single-use recovery link. Setting a password signs out other sessions."
    >
      <form onSubmit={onSubmit} className="space-y-4">
        {localError ?? error ? <Alert>{localError ?? error}</Alert> : null}
        <Field
          label="New password"
          name="password"
          type="password"
          autoComplete="new-password"
          minLength={8}
          required
        />
        <Field
          label="Confirm new password"
          name="confirm"
          type="password"
          autoComplete="new-password"
          minLength={8}
          required
        />
        <Submit pending={pending}>Update password</Submit>
      </form>
    </AuthCard>
  );
}
