# Authentication — required Supabase and Vercel configuration

The application source is complete; authentication cannot work in an
environment until the values below exist there. This file lists exactly what
must be set by hand. Nothing here is a secret except the service-role key,
which is server-only and is never read by the web app.

## 1. Vercel environment variables

Project: `vibecheck` (`prj_ZN2lhYjkrFng9Dv2yZfFrDZdCLs4`).

| Variable | Scope | Value |
| --- | --- | --- |
| `NEXT_PUBLIC_SUPABASE_URL` | Production, Preview, Development | `https://<project-ref>.supabase.co` |
| `NEXT_PUBLIC_SUPABASE_ANON_KEY` | Production, Preview, Development | publishable key (`sb_publishable_…`) or legacy anon JWT |
| `SUPABASE_URL` | Production, Preview, Development | same URL (server-side reads) |
| `SUPABASE_ANON_KEY` | Production, Preview, Development | same publishable key (server-side reads) |

Notes:

- A variable is visible to an environment only if its scope includes that
  environment. A key scoped to Production alone leaves every Preview and
  Development deployment unconfigured, which is the state the login banner
  reports.
- `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY` is accepted as a synonym for the anon
  key.
- The browser and server clients refuse a service-role key even if it is pasted
  into one of the public names.
- Changing a variable requires a new deployment: `NEXT_PUBLIC_*` values are
  compiled into the pages that render them.
- `SUPABASE_SERVICE_ROLE_KEY` belongs to the FastAPI backend only. It is not
  used by any client in this app.

## 2. Supabase authentication settings

Project: `wvdcndzdcrqussasscnx` (from the configured URL).

Authentication → URL configuration:

- **Site URL**: `https://vibecheck-kange1.vercel.app` (production), or the
  custom domain once one is attached.
- **Redirect URLs** (add every origin that will sign in):
  - `https://vibecheck-kange1.vercel.app/auth/callback`
  - `https://vibecheck-coral-three.vercel.app/auth/callback` (if used)
  - `https://vibecheck-git-integration-security-engine-kange1.vercel.app/auth/callback`
  - `http://localhost:3000/auth/callback`
  - `http://localhost:3001/auth/callback`

Email templates — the callback route accepts both flows:

- Default `{{ .ConfirmationURL }}` works in the browser that started the flow
  (PKCE code exchange).
- For links opened on a different device, point the templates directly at the
  app with the token hash, e.g.

  ```
  {{ .SiteURL }}/auth/callback?token_hash={{ .TokenHash }}&type=signup&next=/app
  ```

  Use `type=recovery` for “Reset password” and `type=invite` for invites.
- Confirm email / recovery policies are left exactly as configured in the
  project; the app does not bypass them.

## 3. What the code does when configuration is missing

- The public marketing pages keep rendering.
- `/login`, `/register`, `/forgot-password` and `/reset-password` show the
  specific missing variable rather than a generic failure, and refuse to
  pretend a sign-in happened.
- Protected console routes redirect to `/login?next=…`; `/api/scan` answers 401.
