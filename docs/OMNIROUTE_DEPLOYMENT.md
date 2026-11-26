# OmniRoute gateway deployment (VibeCheck V1)

This document deploys **only the gateway**. It cannot make AI work on its own, and
the shipped policy does not pretend otherwise.

## What OmniRoute is, and is not

OmniRoute (`github.com/cheaper-inference/OmniRoute`, MIT) is a routing and
protocol gateway: it holds provider credentials, normalises request shapes and
picks a route. It provides **no inference of its own**. Its own
`docs/getting-started/FREE-TIERS-GUIDE.md` says installing it does not guarantee a
chat response, and that you still sign up with each provider that needs an
account.

VibeCheck V1 therefore separates two questions:

1. **Is the gateway running?** — this document.
2. **Is there an approved keyless model?** — `backend/app/ai/eligibility.py`,
   which currently approves **nothing** (`NO_ELIGIBLE_MODEL`).

Gateway health never turns AI on. `workspace_ai` requires an approved allowlist
entry *and* a successful synthetic request before a workspace becomes `active`.

## Version pin

| Field | Value |
| --- | --- |
| Repository | `https://github.com/cheaper-inference/OmniRoute` |
| Pinned ref | `release/v3.8.55` |
| License | MIT |
| Runtime | Node ≥ 22.22.2; Docker image built from source (upstream ships no versioned image tag) |
| State | SQLite and related files under `DATA_DIR` (`/app/data`) |

Upstream publishes release branches and a `docker-compose.yml` that **builds**
locally (`image: omniroute:base`). There is no `ghcr.io/...:3.8.55` to pull, so
this deployment builds from the pinned ref. After your first successful build,
record the commit SHA and replace the ref with it:

```bash
git ls-remote https://github.com/cheaper-inference/OmniRoute.git refs/heads/release/v3.8.55
# then, in docker-compose.yml:
#   context: https://github.com/cheaper-inference/OmniRoute.git#<40-char-sha>
```

Never switch to `main` or `latest` on a running deployment.

## Host requirements

* A persistent Linux host with Docker Compose v2 — not Vercel, not a serverless
  platform. The gateway needs a writable disk and a long-running process.
* 2 GB RAM, 1 vCPU, 5 GB disk minimum (the build needs more transiently).
* The VibeCheck FastAPI backend on the same host, or able to reach it over a
  private network. `BACKEND_PUBLIC_URL` on the web app does not make the gateway
  reachable; the backend calls it server-side.

## Deploy

```bash
cd deploy/omniroute
cp .env.example .env
# fill in JWT_SECRET, API_KEY_SECRET, INITIAL_PASSWORD, STORAGE_ENCRYPTION_KEY
#   openssl rand -hex 32   # for each
docker compose --env-file .env up -d --build
docker compose ps
docker compose logs -f omniroute
```

Wait for the healthcheck to report `healthy`. The first build is slow (full
Next.js production build); subsequent starts are seconds.

## Network and exposure

| Port | Published | Purpose |
| --- | --- | --- |
| 20129 | `127.0.0.1` only | Gateway API used by the VibeCheck backend |
| 20128 | **not published** | Admin dashboard |
| 6379 | **not published** | Redis, reachable only from the compose network |

* `REQUIRE_API_KEY=true` is mandatory. The API is never anonymous.
* `API_HOST` is `0.0.0.0` *inside* the container so the loopback host mapping
  works; the host binding is what keeps it private.
* Do not add `0.0.0.0:20129:20129`, a public reverse proxy, or a DNS record.
* Dashboard access, if ever needed, is `ssh -L 20128:127.0.0.1:20128 host`, never
  a published port.
* Run behind the host firewall as well; loopback binding is the first control,
  not the only one.

## Wire it to VibeCheck

Backend environment (names only — set values through your secret store):

| Variable | Meaning |
| --- | --- |
| `OMNIROUTE_BASE_URL` | `http://127.0.0.1:20129` on the gateway host |
| `OMNIROUTE_API_KEY` | the value of `API_KEY_SECRET`/the key OmniRoute issued |
| `AI_KEYLESS_ALLOWLIST` | JSON array of reviewed entries; empty ships |
| `AI_WORKSPACE_DAILY_LIMIT` | per-workspace daily requests (default 100) |
| `AI_WORKSPACE_HOURLY_LIMIT` | per-workspace hourly requests (default 20) |
| `AI_WORKSPACE_CONCURRENCY` | simultaneous requests per instance (default 2) |
| `AI_MAX_CONTEXT_CHARS` | maximum evidence characters per request |
| `AI_MAX_OUTPUT_TOKENS` | maximum generated tokens (default 900) |
| `AI_REQUEST_TIMEOUT_SECONDS` | gateway timeout (default 60) |

Verify from the backend host:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' \
  -H "Authorization: Bearer $OMNIROUTE_API_KEY" \
  http://127.0.0.1:20129/v1/models
```

A `401` means the key does not match. A connection refusal means the gateway is
down. Neither proves a model works: that is what
`POST /v1/workspaces/{id}/ai/activate` verifies with a synthetic request, and it
still requires an approved allowlist entry.

## Background workers

Activation is processed by the existing worker (`backend/app/worker.py`), which
now calls `WorkspaceAi().process_queued()` each loop. Run it as a service:

```bash
cd backend
WORKER_ID=ai-1 python -m app.worker
```

Deploy it on the same persistent host as the gateway or one with network access to
it. A worker that cannot reach the gateway marks the workspace `unavailable`
instead of pretending to be ready.

## Operating it

* **Health**: `GET /v1/workspaces/{id}/ai/health` (authenticated) reports gateway
  reachability *and* whether an approved model exists. Both are required.
* **Logs** never contain the gateway key or provider credentials; the client is
  in `backend/app/ai/omniroute.py`.
* **Backups**: `deploy/omniroute/data/` holds SQLite state. Stop the container or
  use `sqlite3 .backup`, then copy.
* **Upgrade**: change the pinned ref, `docker compose up -d --build`, re-run the
  health check, then re-activate AI in each workspace to re-verify the route.
* **Rotate the API key**: stop the backend, change `API_KEY_SECRET`/the issued key,
  recreate the gateway, update `OMNIROUTE_API_KEY`, restart the backend.

## Recovery

| Symptom | Cause | Action |
| --- | --- | --- |
| `docker compose ps` shows `unhealthy` | app not finished booting, or Redis down | check logs; the first boot after a build can take 60s |
| Backend activation says gateway not configured | `OMNIROUTE_BASE_URL` or `OMNIROUTE_API_KEY` unset | set both, restart the backend |
| Activation says model did not answer | no approved model, or provider refused | that is a policy result, not a bug; see below |
| Workspace stuck in `activating` | worker not running | start `python -m app.worker`; the open job is reused, not duplicated |

## Why AI stays off

No entry in OmniRoute's anonymous provider list passes the V1 test. Each is
recorded with its rejection reason in `backend/app/ai/eligibility.py` and shown
to owners in the AI panel. Approval requires a fresh terms review that records
provider, model, auth requirement, free category, terms status, third-party
permission, capabilities and a verification date within 30 days.

Adding `AI_KEYLESS_ALLOWLIST` does **not** bypass the gate: an entry that is
unreviewed, keyed, paid, stale-verified or unclear about third-party use is still
rejected, and the workspace status stays `no_eligible_model`.
