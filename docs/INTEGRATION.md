# Reconciliation branch: `integration/security-engine`

This branch carries the security-engine work that was missing from `main`. It
does **not** re-introduce anything `main` already had, and it deletes nothing.

## What this branch adds

### 1. Scanner-service repairs (two real defects)

**Corrupt advisory database leaked its file handle.**
`AdvisoryDB._connect()` opens SQLite lazily: a corrupt file connects fine and
fails on the first statement. The `except sqlite3.Error` branch dropped
`self._conn` without closing it, so the failed connection kept an OS handle.
On Windows the file then could not be deleted, which is how the failure surfaced
(`test_corrupt_database_is_unavailable` failed during temp-directory cleanup, not
on its own assertion). The connection is now closed before being discarded.

**Closed ports were reported as `filtered` on Windows.**
Measured rather than assumed: on this platform the asyncio proactor surfaces a
refused loopback connect only after ~2.0s (a 3s blocking socket receives
WinError 10061 late; `SO_ERROR` is 0 at timeout). With `DEFAULT_TIMEOUT = 2.5`
and a 0.4s test budget, the connect was cancelled by our own deadline and the
port was labelled `filtered` even though the OS had an answer coming.

The probe now connects through a blocking socket in a worker thread with a
platform-aware floor (`CONNECT_FLOOR`, 3.0s on Windows, 0 elsewhere), then hands
the established socket to asyncio. Identification still rides that same socket,
so a probe costs no extra connection, and genuine silence still reports
`filtered`. The TLS path uses the same connect, so a refused TLS port reports
`closed` as well.

Regression tests added: corrupt database releases its handle; closed port is
closed through the TLS branch; a silent connect is still `filtered`.

### 2. Real scans are login-gated

`/api/scan` previously ran a full URL scan for any caller, rate-limited only by
IP. `lib/supabase/middleware.ts` now answers **401 JSON** for `/api/scan` and its
sub-routes when there is no session, and does the same when auth is not
configured at all (it cannot verify a session, so it refuses). Protected pages
still redirect to `/login?next=…`, including when auth is unconfigured, so the
intended destination survives.

Rate limiting and concurrency limits inside the route are unchanged.

### 3. Registration keeps the intended destination

`/register` did not navigate after sign-up when Supabase already returned a
session, and it discarded `next`. It now:

- validates `next` as a relative in-app path (an absolute value would be an open
  redirect);
- sends it through `emailRedirectTo` so the confirmation link returns there;
- redirects immediately when a session already exists;
- links to `/login?next=…` so the alternative path keeps the destination too.

The auth callback already honoured `next`; this makes registration use it.

### 4. Route aliases

`next.config.ts` redirects `/scanner` → `/scan` and `/app/assessments` →
`/app/scans`. Both target pages exist; neither alias did. `/app/github` is
deliberately **not** redirected: `main` has a GitHub intelligence page there.

### 5. Documentation

- `docs/LOCAL_SETUP.md` — environment checklist, migration list, connectivity
  probes, end-to-end walkthrough, and what cannot be demonstrated without a
  database.
- `docs/INTEGRATION.md` — this file.

## What this branch deliberately does not add

**Security contracts were not re-implemented.** `main` already has a complete,
richer implementation: `backend/app/contracts.py`, `backend/app/v2_service.py`,
routes in `backend/app/api_v2.py`, `lib/contracts.ts`,
`components/contracts/*`, `app/(app)/app/contracts/*`, the tables in
`supabase/migrations/20261109000002_v2_omniroute.sql`, and
`tests/test_contracts_v2.py`. It covers draft editing, immutable approved
versions (trigger-enforced), version history, starter requirement suggestions
and verification results/receipts.

A parallel implementation written in a different checkout used the *same* table
names (`security_contracts`, `security_contract_versions`,
`security_requirements`) with an incompatible column set, and the *same* routes
(`POST/GET /v1/.../contracts`, `/v1/contracts/{id}`, versions, approve). Merging
it would have created duplicate tables, duplicate routes and a schema conflict.
It was therefore not merged; the V2 implementation is the one that stands.

For the same reason the checkout-local evidence explorer, AppShell navigation
and PDF bundle configuration were not merged: `main` already has an evidence
explorer backed by OmniRoute executions and receipts, a navigation that includes
Contracts/Evidence/GitHub intelligence, and an `app/api/scan/[scanId]/pdf` route.

## Verification

Run from the repository root unless noted:

```bash
cd scanner-service && python -m pytest -q
cd backend && python -m pytest -q
npx tsc --noEmit
npm run build
```

The contract and OmniRoute suites belong to V2 and are included in the backend
run. Database-backed checks (applying migrations to a development project,
exercising RLS and the immutability trigger) require a Supabase development
project and were not performed here; see `docs/LOCAL_SETUP.md`.
