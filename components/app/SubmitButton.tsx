"use client";

import { useFormStatus } from "react-dom";

import { cn } from "@/lib/cn";

/**
 * Submit button for forms that post to a server action.
 *
 * Server actions round-trip to the server, so the browser has no automatic
 * pending state. `useFormStatus` reports the enclosing form's submission, which
 * gives the click immediate feedback, blocks a second submit (a double click
 * used to send two requests) and keeps the label honest about what is running.
 *
 * No percentage or fake progress: the label says what is happening, and the
 * form's own result message says what happened.
 */
export function SubmitButton({
  children,
  pendingLabel,
  className,
  confirm,
  disabled,
  ariaLabel,
}: {
  children: React.ReactNode;
  pendingLabel?: string;
  className?: string;
  /** Native confirmation before the action runs (destructive actions only). */
  confirm?: string;
  disabled?: boolean;
  ariaLabel?: string;
}) {
  const { pending } = useFormStatus();

  return (
    <button
      type="submit"
      aria-label={ariaLabel}
      aria-busy={pending || undefined}
      disabled={pending || disabled}
      onClick={(event) => {
        if (confirm && !window.confirm(confirm)) event.preventDefault();
      }}
      className={cn(className, "disabled:cursor-not-allowed disabled:opacity-50")}
    >
      {pending ? (pendingLabel ?? "Working…") : children}
    </button>
  );
}
