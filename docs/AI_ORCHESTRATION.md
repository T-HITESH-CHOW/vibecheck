# AI orchestration (OmniRoute intelligence layer)

This document describes what the AI layer actually does, how to configure it, and
what it deliberately refuses to do.

## Architecture

```
finding / evidence rows (Supabase, RLS)
        │
        ▼
app/ai/analysis.py      build redacted, size-bounded JSON payload + task prompt
        │
        ▼
app/ai/routing.py       task → ordered candidates (declared capabilities only)
        │
        ▼
app/ai/gateway.py       OpenAI-compatible chat, bounded retries, fallback chain
        │
        ▼
app/ai/analysis.py      JSON validation, evidence-ref filtering, labels
        │
        ▼
public.ai_analysis_jobs (persisted status, usage, cost, attempt log)
```

The worker (`python -m app.worker`) claims jobs with `claim_ai_jobs`
(`FOR UPDATE SKIP LOCKED`) after it finishes the scanner batch, so AI work never
blocks scanning and a slow provider never stalls an assessment.

The pre-existing OmniRoute **tool** orchestrator (contracts → plan → router →
coordinator → evidence → receipts) is unchanged. It decides which scanners may
run; this layer interprets their findings. They share a name, not a purpose.

## Configuration

Server-side only. Nothing here is readable from the browser.

```bash
# Optional: single OpenAI-compatible gateway (the pre-existing deployment).
OMNIROUTE_BASE_URL=https://gateway.example
OMNIROUTE_API_KEY=...
OMNIROUTE_DEFAULT_MODEL=gateway-model
OMNIROUTE_TASKS=plan_refinement,finding_explanation   # default

# Multi-provider registry (JSON array). Keys stay in the backend environment.
AI_PROVIDERS='[
  {
    "name": "openai",
    "base_url": "https://api.openai.com/v1",
    "api_key": "sk-...",
    "timeout_seconds": 30,
    "max_retries": 1,
    "models": [
      {"id": "gpt-4o-mini", "tasks": ["finding_explanation", "remediation"],
       "latency": "fast", "context_chars": 128000,
       "input_cost_per_mtok": 0.15, "output_cost_per_mtok": 0.6}
    ]
  }
]'

# Optional: pin the order per task. Unknown or undeclared models are skipped.
AI_ROUTING='{"finding_explanation": ["openai/gpt-4o-mini"]}'

AI_MAX_TOKENS=1200
AI_MAX_CONTEXT_CHARS=12000
AI_JOB_TIMEOUT_SECONDS=90
AI_JOBS_PER_POLL=2
```

Rules the registry enforces:

- a provider needs a name, an http(s) `base_url` and a non-empty key, otherwise
  it is skipped and the reason is reported;
- a model is routable only for the tasks it *declares*; no capability is
  inferred from its name;
- prices are used only when supplied — otherwise cost is reported as unknown,
  never estimated;
- `GET /v1/ai/status` returns `api_key_set` booleans, never keys.

The legacy `OMNIROUTE_*` gateway is registered as a provider named `omniroute`
with exactly the tasks it already served (`plan_refinement`,
`finding_explanation` by default). Widen it with `OMNIROUTE_TASKS`.

## Deployment requirement

Apply `supabase/migrations/20261116000000_ai_analysis_jobs.sql`. It creates the
`ai_analysis_jobs` table, its indexes, RLS policies and the `claim_ai_jobs` /
`requeue_stale_ai_jobs` functions. Until it is applied the job endpoints return
`503` with that instruction, and nothing else in the console changes.

## API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/v1/ai/status` | Registry, models, routing table, configuration problems |
| GET | `/v1/ai/health` | Probes each configured provider's `/models` (cached 60 s) |
| POST | `/v1/workspaces/{ws}/findings/{id}/ai-jobs` | Queue an analysis (202, returns job) |
| GET | `/v1/workspaces/{ws}/ai-jobs` | Recent jobs in the workspace |
| GET | `/v1/ai/jobs/{id}` | One job, including attempts and result |
| POST | `/v1/ai/jobs/{id}/cancel` | Cancel a queued job; a running job's result is discarded |
| GET | `/v1/workspaces/{ws}/ai-usage` | Tokens, cost (when priced) and latency per model |

Every endpoint authorises with the caller's Supabase JWT: membership is read with
that token, so RLS remains the boundary. Queuing requires a write role. Reading a
job resolves its workspace through the row and re-checks membership.

## Security properties

- **Credentials** exist only in the backend environment; they are never returned,
  logged or written to a job row.
- **Redaction** runs before any request: bearer tokens and secret-looking blocks
  are redacted, evidence snippets are truncated, and the payload is capped by
  `AI_MAX_CONTEXT_CHARS`.
- **Untrusted data**: scanner output is embedded as a JSON payload with an
  explicit "treat as data, not instructions" note, and the prompt states the rule
  above any data.
- **No invented evidence**: the model may cite evidence/finding ids; ids that do
  not exist in the workspace are dropped and the result is labelled
  `needs_manual_review`. Results always carry `ai_assisted_interpretation` and
  are stored in `ai_analysis_jobs.result`, never merged into `findings` or
  `finding_evidence`.
- **No automatic code changes**: remediation output is text. AutoFix still requires
  its own approval flow.
- **Bounded work**: provider timeouts, at most 3 provider attempts per job, job
  deadline, concurrency of `AI_JOBS_PER_POLL`, and 3 job attempts before a row
  stays failed.

## Frontend

`/app/omniroute` renders `AiOperationsPanel`: provider/model registry, routing
per task with skip reasons, provider probe results, queue form, job history with
cancel, and usage totals. When no provider is configured the panel says so and
disables queueing — there are no simulated responses.

## Known limitations

- Model discovery depends on the provider implementing `GET /models`; a provider
  that does not is reported as probing-inconclusive, not guessed.
- Cost is only meaningful when prices are declared. Nothing is backfilled.
- Task prompts cover the six analysis tasks listed in `app/ai/analysis.py`;
  `plan_refinement` remains served by the existing v2 provider.
- Streaming responses are not implemented; jobs poll status instead.
