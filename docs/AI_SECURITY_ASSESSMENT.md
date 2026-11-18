# AI security assessment

The assessment feature reviews a **stored source snapshot** and the workspace's
**stored scanner findings**. It never invents findings, never contacts a target
without a recorded authorisation *and* a separate human approval, and never
promotes a model's opinion to confirmed evidence.

## Pipeline

`app/assistant/runner.py` runs in the existing scanner worker
(`python -m app.worker`), claiming rows with `claim_ai_security_assessments`:

1. **Snapshot** — `project_sources.storage_path` → `storage.read_source` →
   `storage.safe_extract` into a temporary directory (deleted afterwards).
2. **Profile** (`review.build_profile`) — languages, frameworks (reusing
   `omniroute.adapters.detect`), entry points, manifests, test count, and which
   files belong to each security category. Deterministic, no AI needed.
3. **Review focus** (`review.review_focus`) — one item per matched category
   containing design questions. Classification `needs_human_verification`.
4. **Scanner correlation** (`review.finding_groups`) — stored findings grouped by
   category and rule, keeping their ids. Classification `scanner_confirmed`.
5. **Design review** (`ai_review.review`) — optional. One OmniRoute call per
   category using task `architecture_review`; payload is a bounded, redacted
   slice (≤6 excerpts × 1400 chars). Cited paths that do not exist in the
   snapshot are dropped. Classification `ai_hypothesis`, always paired with
   `needs_verification`.
6. **Validation** (`validation.run`) — optional and approval-gated. See below.
   Successful header observations become `independently_verified`.
7. **Summary** — counts per classification, model usage per category, validation
   outcome.

A provider failure, timeout, invalid JSON or missing key only fails that one
category call: the deterministic items are still stored and the assessment still
completes. Nothing here blocks scanner execution — assessments run after the
scanner batch in the same loop.

## Validation rules

| Rule | Enforcement |
| --- | --- |
| Written authorisation | `authorization.statement` ≥ 20 chars, `confirmed: true`, `confirmed_by` recorded |
| Human approval | assessment is created `awaiting_approval`; the worker sends nothing until `approved_by` is set |
| Allowlist | target origins must match exactly; paths must match an allowed prefix |
| SSRF / DNS | every URL passes `assessment.urlguard.guard_url` (private, loopback, metadata refused) |
| Request budget | `max_requests` 1–25, each target × path pair counted |
| Timeouts | `timeout_seconds` 1–10 per request plus a total budget |
| Cancellation | checked before each request and between pipeline stages |
| Non-destructive | only `GET`/`HEAD`; no body, no query string, no cookies, no credentials |
| Audit | every attempt and every refusal is written to `ai_assessment_validations` |

No exploitation, fuzzing, credential attacks, or access to unrelated hosts is
implemented. Anything outside the table above is refused and recorded.

## Classification

| Value | Meaning | Evidence |
| --- | --- | --- |
| `scanner_confirmed` | Produced by a scanner, stored with evidence | finding + evidence rows |
| `independently_verified` | Computed from a response this assessment fetched | request URL + response headers |
| `ai_hypothesis` | Model output over redacted excerpts | cited file paths only |
| `needs_human_verification` | Review question or focus item | matched file paths |
| `remediated` | A human marked it fixed and regression-tested | triage action |

`PATCH /items/{id}` refuses to mark an `ai_hypothesis` item `verified`; it must be
triaged through evidence instead.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/v1/workspaces/{ws}/security-assessments` | queue an assessment (202) |
| GET | `/v1/workspaces/{ws}/security-assessments` | history |
| GET | `/v1/security-assessments/{id}` | detail + items + validation audit |
| POST | `/v1/security-assessments/{id}/cancel` | cancel |
| POST | `/v1/security-assessments/{id}/approve-validation` | human approval for validation |
| PATCH | `/v1/security-assessments/{id}/items/{item}` | triage an item |

All endpoints require a workspace member with the caller's own JWT; state-changing
ones require `owner`/`admin`/`analyst`/`developer`.

## Deployment

1. Apply `supabase/migrations/20261117000000_ai_security_assessments.sql`
   (and `20261116000000_ai_analysis_jobs.sql` for AI jobs).
2. `SUPABASE_SERVICE_ROLE_KEY` must be set — the worker writes with it.
3. Optional: `AI_PROVIDERS` with a model declaring `architecture_review`
   (see `docs/AI_ORCHESTRATION.md`). Without it, assessments run deterministically
   and the page reports which categories were skipped and why.

## Limitations

- Review is static: file paths, manifests and redacted excerpts. No call graphs,
  no runtime tracing, no dependency resolution beyond what scanners report.
- `GET`/`HEAD` header checks only; the validation step cannot prove an
  access-control flaw. Those stay `needs_human_verification`.
- One provider call per category, sequentially, capped at 8 categories.
- Responses are truncated; a large monolith gets an incomplete inventory.
