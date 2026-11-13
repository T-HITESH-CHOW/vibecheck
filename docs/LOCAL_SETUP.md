# Local environment checklist

This file lists exactly what a checkout needs before the authenticated flow can
run, what each variable does, and how to prove the stack is connected. It does
not contain secrets; `.env.example` holds the names with instructions, and
`.env.local` is where your values go (it is git-ignored).

Nothing here asks you to touch production. Use a development Supabase project or
the Supabase CLI on this machine.

---

## 1. What the code needs

| Layer | Required | Purpose |
|---|---|---|
| Web app (browser) | `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_ANON_KEY` | Sign-in, session cookies, RLS-scoped reads |
| Web app (server) | `NEXT_PUBLIC_SITE_URL`, `NEXT_PUBLIC_BACKEND_URL` | Callback origin, API calls from the console |
| FastAPI backend | `SUPABASE_URL`, `SUPABASE_ANON_KEY` | Verify user JWTs, apply RLS on user-scoped reads |
| FastAPI backend | `SUPABASE_SERVICE_ROLE_KEY` | Privileged writes after the caller is authorised |
| FastAPI backend | `FRONTEND_URL` | CORS origin for the console (localhost is always allowed) |
| Worker | same as backend | Queue claims and finding persistence |
| Scanner (`scanner-service`) | `SCAN_SECRET` | Shared secret for `POST /scan` |
| Web → scanner | `SCANNER_URL` (defaults to local), `SCAN_SECRET` | Website assessment path |
| Optional AI | `OMNIROUTE_BASE_URL`, `OMNIROUTE_API_KEY`, `OMNIROUTE_DEFAULT_MODEL` | Model-backed planning; without it the planner falls back deterministically and says so |
| Optional GitHub App | `GITHUB_APP_ID`, `GITHUB_PRIVATE_KEY`, `GITHUB_APP_SLUG`, `GITHUB_WEBHOOK_SECRET`, `GITHUB_STATE_SECRET` | Read-only repository import on the backend |
| Optional GitHub OAuth | `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` | "Connect GitHub" on `/source` |
| Optional | `SUPABASE_JWT_SECRET` | HS256 tokens for local tests only; leave empty otherwise |

`npm run dev:all` reads `.env.local` once and passes the same values to the web
app, the API, the worker and the scanner, so they cannot drift onto different
projects.

---

## 2. Database

Two supported ways to get one:

**A. Supabase CLI (needs Docker Desktop)**

```bash
supabase start                 # prints API URL, anon key, service_role key
supabase db reset              # applies every migration in supabase/migrations
```

Copy the printed API URL and keys into `.env.local`. Local defaults:
`NEXT_PUBLIC_SUPABASE_URL=http://127.0.0.1:54321`.

**B. A hosted development project**

```bash
supabase link --project-ref <dev-ref>
supabase db push               # applies only migrations not already present
```

`supabase db push` on a development project is the intended path. Do not point
this at production.

### Migrations in this checkout

| File | Contents |
|---|---|
| `20261109000000_baseline_early_access.sql` | early-access list |
| `20261109000001_core.sql` | workspaces, projects, scans, findings, plans, reports, RLS |
| `20261110000000_scan_quota.sql` | per-user scan quota |
| `20261110000001_scan_fixes.sql` | queue/finding corrections |
| `20261110000002_github_connections.sql` | GitHub connection storage |
| `20261109000002_v2_omniroute.sql` | contracts, versions, requirements, OmniRoute plans/executions, verification runs, receipts, GitHub change events |

All are additive. Nothing alters or drops an existing object.

After applying, this must return a row, not an error:

```bash
curl -s "$SUPABASE_URL/rest/v1/security_contracts?select=id&limit=1" \
  -H "apikey: $SUPABASE_ANON_KEY"
# [] — empty array means the table exists and RLS hid every row, which is correct
```

An error mentioning `relation "public.security_contracts" does not exist` means
the V2 migration was not applied.

---

## 3. Connectivity checks

```bash
# Backend sees Supabase and its own config
curl -s localhost:8000/health
# {"status":"ok","supabase":true,"service_role":true,"omniroute":false,"github":false}

# Every registered tool and its contract
curl -s localhost:8000/v1/tools | head -c 400

# Signed-out contract read must be refused
curl -s -o /dev/null -w '%{http_code}\n' localhost:8000/v1/contracts/anything
# 401

# Console redirects signed-out visitors with the destination preserved
curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' localhost:3000/app/contracts
# 307 http://localhost:3000/login?next=%2Fapp%2Fcontracts
```

---

## 4. End-to-end walkthrough

With the stack above running (`npm run dev:all`) and a fresh test account:

1. Open `http://localhost:3000` — the marketing site renders without a session.
2. `/login` → register a test account (the callback returns you to `next`).
3. Create a workspace from `/app/workspaces`; it becomes the active workspace.
4. `/app/projects/new` → create a project (type `web_app`).
5. `/app/projects/<id>` → upload a small ZIP you control (a few files, one
   synthetic secret such as `API_KEY=test-value-not-real`).
6. `/app/omniroute` → generate a plan for that project. Read the steps, the
   rejected list and the plan id. Without gateway credentials the plan is the
   deterministic registry fallback and is labelled `fallback`.
7. Start the assessment from the project page. The tools listed in the plan are
   the ones queued.
8. `/app/scans/<id>` → "Tools that executed" and the orchestration plan; the
   status moves queued → running → completed once the worker runs.
9. `/app/findings` → findings tied to that scan; open one and read its evidence.
10. `/app/evidence` → the stored, redacted snippet rows.
11. `/app/contracts` → create a contract for the project.
12. Add requirements by hand, or accept the suggestion library; every stored
    suggestion is marked `proposed` and remains `draft`.
13. Approve the version (owner/admin/analyst). The version freezes: editing now
    answers 409 until you create a new draft version.
14. Record a verification result per requirement (`passed`, `failed`,
    `inconclusive`, `error`) with an optional evidence reference. Passed sets the
    requirement to `verified`; failed sets `failed`; inconclusive records the row
    without inventing a verdict.
15. `/app/reports` → generate a technical report and download the PDF.
16. Sign in as a second account with no membership in that workspace: `/app`
    shows no workspace, and every object URL answers 404.

---

## 5. Authentication: the dialog, the calls, and the dashboard settings

The public site has one auth dialog (`components/auth/AuthModal.tsx`, mounted by
`AuthDialogProvider` in the marketing layout). "Run scan" opens it before any
work is attempted, keeps the URL, and starts the scan by itself once the visitor
is authenticated. The header's "Sign in" opens the same dialog; `/login`,
`/register`, `/forgot-password` and `/reset-password` remain the full-page forms.

Client calls (browser client, `lib/supabase/client.ts`): `signInWithPassword`,
`signUp` (with `emailRedirectTo` → `/auth/callback?next=…`),
`resetPasswordForEmail` (→ `/auth/callback?next=/reset-password`). Server side:
`signOutAction` and the middleware's `getUser()` refresh the cookie session.

Environment variables (frontend; `.env.local` locally, Preview + Production on
Vercel):

- `NEXT_PUBLIC_SUPABASE_URL`
- `NEXT_PUBLIC_SUPABASE_ANON_KEY`

The service-role key (`SUPABASE_SERVICE_ROLE_KEY`) is server-only and must never
be exposed to the browser or prefixed with `NEXT_PUBLIC_`.

Next.js only inlines `NEXT_PUBLIC_*` values at build time, so a deployment that
stores the Supabase values as `SUPABASE_URL` / `SUPABASE_ANON_KEY` (as the
existing Vercel project did) leaves every browser client unconfigured even
though the server works. The root layout therefore injects those public values
into the document (`window.__VIBECHECK_PUBLIC__`), and `lib/env.ts` reads them at
runtime. Precedence is: `NEXT_PUBLIC_*` if set, otherwise the injected runtime
values from `SUPABASE_URL` / `SUPABASE_ANON_KEY`. Both are public by design —
RLS is the boundary — and the service-role key is never included.

Supabase publishable keys (`sb_publishable_…`) are accepted as-is by the pinned
SDK (`@supabase/supabase-js` 2.119, `@supabase/ssr` 0.7); no JWT-shaped `anon`
key is required.

Supabase dashboard → Authentication → URL configuration:

- **Site URL**: `http://localhost:3000` locally, the deployed origin otherwise.
- **Redirect URLs**: add `<origin>/auth/callback` for every origin in use (local
  and deployed). The callback exchanges the code and then redirects, so a missing
  entry here is the usual cause of a confirmation link landing on the Site URL.
- **Email provider**: enabled, otherwise sign-up returns no session and no
  confirmation mail is sent.
- **Password policy**: the client enforces a minimum of 8 characters; keep the
  project's minimum at 8 or lower.

`next` return destinations are validated by `lib/safe-next.ts`: only relative
same-origin paths are honoured, so `//host` and absolute URLs are refused.

Not configured in this repository: GitHub OAuth sign-in (no `signInWithOAuth`
call and no provider setup), and custom SMTP.

## 6. GitHub App: connection, repositories, branches and commits

The GitHub integration is a read-only App, not an OAuth login. One installation
belongs to one workspace (`public.github_installations`), and every repository
read is checked against that workspace.

Flow:

1. Owner/admin opens **Settings → GitHub → Connect GitHub**.
2. `/api/integrations/github/install` checks the session and the admin role,
then redirects to `https://github.com/apps/<GITHUB_APP_SLUG>/installations/new`
with an HMAC-signed, 10-minute `state` carrying the workspace and user.
3. GitHub returns to the App's **Setup URL**, `/api/integrations/github/callback`.
That route verifies the state signature, expiry and the signed-in user, then
calls the backend, which re-checks the role and verifies the installation with
GitHub before inserting the row.
4. A project's **GitHub import** panel lists the repositories those installations
expose, then the branches, then recent commits. The import is pinned to the
selected commit SHA; manual `owner/name` entry remains as a fallback.
5. **Disconnect** sets `revoked_at`, which removes the installation from every
listing without deleting history.

GitHub App settings:

- Permissions: **Repository contents — read-only** (nothing else).
- Setup URL: `https://<your-host>/api/integrations/github/callback`.
- Webhook URL: `https://<backend-host>/v1/integrations/github/webhook`.

Environment variables (frontend and backend):

- `GITHUB_APP_ID`
- `GITHUB_APP_SLUG` (frontend needs it to build the install URL)
- `GITHUB_PRIVATE_KEY` (PEM; `\n` escapes are accepted)
- `GITHUB_WEBHOOK_SECRET`
- `GITHUB_STATE_SECRET` (frontend; signs the installation `state`)

Without the App credentials, every endpoint answers 503 and the UI says so; no
installation is simulated. The branch/commit listing is covered by
`backend/tests/test_github_installations.py` with a fake HTTP transport, not by
a live GitHub account.

## 7. Known blockers in a checkout without a database

The following cannot be demonstrated and are not faked anywhere in the UI:

- registration, login, session persistence, workspace creation/switching
  (the dialog renders and its validation runs, but submission needs the keys
  above; it reports "Authentication is not configured" instead of pretending)
- project creation, uploads, scans, findings, evidence, reports
- contract creation, approval, verification, version history
- PDF download
- the console's own rendering (it redirects to `/login` because there is no
  session, and there is no session because there is no auth server)

What still runs without a database: the marketing site, the scanner CLI, the
backend's unit and HTTP contract tests, the production build, and the
deterministic planning fallback.
