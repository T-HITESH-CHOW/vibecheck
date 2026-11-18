# Deploying the FastAPI assessment service

The website (`vibecheck` on Vercel) and the assessment API
(`backend/`, FastAPI) are two processes. The public URL scanner on `/scan`
does **not** depend on this service: it calls `scanner-service/`, which is
already deployed as `vibecheck-scanner`. Everything under `/app` (projects,
queued assessments, findings, reports, scanner management, GitHub integration)
does depend on it.

## Current state

- `vibecheck-scanner` — deployed, `/health` answers
  `{"status":"ok","engine":"vulnscan 0.1.0","python":"3.12.16"}`.
- `backend/` (FastAPI + worker) — **not deployed anywhere**. The repository has
  no deployment manifest or URL for it, so the console reports that
  `NEXT_PUBLIC_BACKEND_URL` is not set rather than pretending it is reachable.

## Why Vercel does not host it

The service needs four things that a serverless function cannot provide:

1. a long-running worker (`app/worker.py`) that polls `scan_jobs` and executes
   scanner subprocesses for minutes at a time;
2. a writable, persistent source-storage directory (`SOURCE_STORAGE_DIR`) for
   uploaded archives and raw scanner output;
3. native binaries on `PATH` (Semgrep, plus the optional scanners);
4. more than the 300 s function ceiling for deep scans.

## Compatible hosting

Any container host with a persistent volume and a second process works. Known
compatible options: Render, Railway, Fly.io, or a small VM behind a reverse
proxy. The service is a plain Python 3.11+ app; no platform-specific code is
needed.

Steps:

1. Build an image that installs `backend/requirements.txt` and
   `semgrep` (for example `pip install semgrep`), plus the optional binaries
   you intend to enable.
2. Start the API: `uvicorn app.api:app --host 0.0.0.0 --port $PORT`.
3. Start the worker as a second process:
   `python -m app.worker` (respects `WORKER_ID`, `WORKER_POLL_SECONDS`).
4. Mount the volume at `SOURCE_STORAGE_DIR` and set `SOURCE_STORAGE_DIR` to it.
5. Set the environment variables below.
6. Point the website at the service with `BACKEND_PUBLIC_URL` (or
   `NEXT_PUBLIC_BACKEND_URL`) and redeploy the frontend.

## Environment variables for the backend

| Variable | Purpose |
| --- | --- |
| `SUPABASE_URL` | Supabase project URL (also used to verify user JWTs) |
| `SUPABASE_ANON_KEY` | publishable/anon key for user-scoped reads |
| `SUPABASE_SERVICE_ROLE_KEY` | privileged writes; **never** expose to the browser |
| `FRONTEND_URL` | CORS allow-list; comma-separated (production, preview, localhost) |
| `BACKEND_PUBLIC_URL` | this service's public origin |
| `SOURCE_STORAGE_DIR` | persistent directory for sources and raw scanner output |
| `SCANNER_BIN`, `SCANNER_TIMEOUT_SECONDS`, `JOB_TIMEOUT_SECONDS`, `MAX_ATTEMPTS` | scanner runtime limits |
| `GITHUB_APP_ID`, `GITHUB_APP_SLUG`, `GITHUB_PRIVATE_KEY`, `GITHUB_WEBHOOK_SECRET`, `GITHUB_STATE_SECRET` | only if the GitHub integration is used |
| `OMNIROUTE_BASE_URL`, `OMNIROUTE_API_KEY`, `OMNIROUTE_DEFAULT_MODEL` | only if AI features are used |

## Frontend variables

- `BACKEND_PUBLIC_URL` — read by the root layout and injected into the browser,
  so it works for Production and Preview without a rebuild of the value into
  the bundle. This is the recommended name.
- `NEXT_PUBLIC_BACKEND_URL` — also accepted, inlined at build time.

The browser refuses a `localhost` backend when the page itself is not on
localhost, and reports a malformed URL as a configuration error instead of
attempting a request.

## Health and verification

```
curl https://<backend-origin>/health
curl https://<backend-origin>/v1/scanners
```

`/health` reports `{"status":"ok","supabase":…,"service_role":…,"omniroute":…,"github":…}`
so a deployment missing the service-role key says so instead of failing later.
`/v1/scanners` is unauthenticated and returns the real scanner inventory.
Authenticated endpoints require `Authorization: Bearer <supabase access token>`.
