/**
 * Shared auth copy and validation.
 *
 * Supabase returns provider-level strings; these turn them into messages a
 * person can act on. Nothing here reports success — it only explains failure.
 */

export const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export const MIN_PASSWORD_LENGTH = 8;

export function friendlyAuthError(message: string): string {
  const normalized = message.trim();
  switch (normalized) {
    case "Invalid login credentials":
      return "Email or password is incorrect.";
    case "Email not confirmed":
      return "Confirm your email address first — the link is in your inbox.";
    case "User already registered":
    case "User already exists":
      return "That email already has an account. Sign in instead.";
    case "Password should be at least 6 characters.":
      return `Use at least ${MIN_PASSWORD_LENGTH} characters.`;
    case "Email rate limit exceeded":
      return "Too many attempts. Wait a minute and try again.";
    case "Signups not allowed for this instance":
      return "This project has sign-ups disabled. Ask the owner to enable them in Supabase.";
    case "New password should be different from the old password.":
      return "Choose a password you have not used on this account before.";
    case "Auth session missing!":
      return "This link has expired. Request a new one.";
    default:
      return normalized;
  }
}

/**
 * Supabase hides whether an address is already registered when confirmation is
 * on: it returns a user object with no identities. Reporting that as "check
 * your inbox" would leave the person waiting for mail that never comes.
 */
export function isDuplicateSignup(user: {
  identities?: Array<unknown> | null;
} | null): boolean {
  return Boolean(user && (user.identities?.length ?? 0) === 0);
}

export function validateEmail(email: string): string | null {
  return EMAIL_PATTERN.test(email.trim()) ? null : "Enter a valid email address.";
}

export function validatePassword(password: string): string | null {
  return password.length >= MIN_PASSWORD_LENGTH
    ? null
    : `Use at least ${MIN_PASSWORD_LENGTH} characters.`;
}

const CALLBACK_ERRORS: Record<string, string> = {
  missing_code:
    "That sign-in link is incomplete or was already used. Start again from the sign-in page.",
  callback_failed:
    "That link is invalid or has expired. Request a new one.",
  access_denied: "That link was cancelled. Request a new one.",
  expired: "That link has expired. Request a new one.",
};

/** Message for the `?error=` code the callback route and Supabase append. */
export function callbackErrorMessage(code: string | null | undefined): string | null {
  if (!code) return null;
  return CALLBACK_ERRORS[code] ?? "That link could not be used. Request a new one.";
}
