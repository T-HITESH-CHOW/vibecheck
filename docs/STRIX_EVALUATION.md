# Strix evaluation (usestrix/strix)

**Decision: B — integrate after the existing scanner engine is stable.
Do not integrate now.**

Reason: Strix is an autonomous *active* pentesting agent. It needs Docker, a
paid LLM provider and a writable checkout, and it validates findings by
exploiting them. VibeCheck's scanner guarantees — non-destructive by
construction, no hidden cost, no Docker on the worker — do not hold for it, so
it can only be added as a separate, explicitly authorised service. The existing
static engine (Semgrep, Gitleaks, OSV, Trivy, Checkov, Syft) should be rolled out
and proven first.

---

## Phase 1 — Where Strix would fit

| Surface | Current state | Strix relevance |
| --- | --- | --- |
| Scanner registry (`registry.py`, `ALLOWED_KINDS`) | Fixed tool list, argv built server-side, no shell | Strix would be one more kind, but it is not a `ScannerRun`-shaped child process |
| Adapter contract (`ScannerAdapter.probe/run`) | Availability, version, timeout, cancel, normalised findings | Probe maps to `--version`; run does not fit an in-worker subprocess |
| Job queue (`scan_jobs`, `claim_scan_jobs`) | Per-tool jobs, cancellation watcher, attempts | A Strix job would be a *single* long job (minutes to hours), not per-check |
| Worker | Runs scanners in-process with a temp extraction | No Docker socket in the worker → cannot start the sandbox |
| Findings (`findings`, `finding_evidence`) | Fingerprinted, scanner-versioned, redacted evidence | SARIF entries map cleanly; AI-validated findings need a separate confidence class |
| Assessment lifecycle | queued → running → completed/failed/cancelled; `coverage.partial` | Strix runs would need a budget/stop state and a much longer timeout |
| AI layer (OmniRoute) | Optional, routed, non-blocking | Complementary: explanation of Strix findings, not a replacement |
| Security controls | SSRF guard, allowlists, authorisation statement + human approval for validation | Strix's whole purpose is active exploitation; it cannot run under "passive only" |

## Phase 2 — Compatibility facts (from the upstream repository and docs)

| Item | Finding |
| --- | --- |
| Repository | https://github.com/usestrix/strix |
| Licence | **Apache-2.0** (`pyproject.toml`: `license = "Apache-2.0"`). Commercial use permitted; no copyleft obligation on VibeCheck. The sandbox image is `ghcr.io/usestrix/strix-sandbox` (pinned by tag in `STRIX_IMAGE`, default `1.4.0`), pulled at runtime — review its licence and contents before production use. |
| Maintenance | Active: latest release **v1.7.1**, frequent releases (1.4.x → 1.7.1), hundreds of open PRs, Apache-2.0, Python ≥ 3.12. |
| Runtime | Python ≥ 3.12 CLI (`pip install strix-agent`) plus **Docker** for the sandbox. `DOCKER_HOST`/`STRIX_RUNTIME_BACKEND` configurable. |
| LLM | Required: `STRIX_LLM` (LiteLLM model id) + `LLM_API_KEY`; cloud-provider auth (Vertex/Bedrock) also supported. Verified models are paid; **there is no free inference**. Some frontier providers require a cyber-access programme. |
| Invocation | Headless CLI `strix -n -t <target> --scan-mode quick\|standard\|deep --max-budget USD [--max-turns N] [--fail-on severity]`; exit 0 clean, 1 error, 2 findings. |
| Output | `strix_runs/<run>/vulnerabilities.json`, `vulnerabilities.csv`, `findings.sarif` (SARIF 2.1.0) and per-finding Markdown. |
| Isolation | Local directory targets are **mounted writable** into the sandbox: the agent can modify the files it is given. Targets can also be URLs, domains, repositories or OpenAPI/Postman specs. |
| Resource needs | Docker daemon, a container with a pentesting toolchain, network egress from the sandbox to the target, and enough CPU/RAM for parallel agents (upstream does not publish a hard minimum; a 2-vCPU/4 GB runner is a common CI baseline and insufficient for `deep`). |

### Cost estimate (not a quote)

Strix bills model tokens, capped by `--max-budget`. For VibeCheck budgeting:

| Scan mode | Suggested cap | What the cap means |
| --- | --- | --- |
| `quick` (diff-scoped) | **$2–5** per run | A few agent turns; suitable for PR gates |
| `standard` | **$10–20** per run | Repository + staging target review |
| `deep` | **$30–60** per run | Multi-agent exploration, longest runtime |

These are planning envelopes, **not measured costs**: token consumption depends
on the model, target size and how much the agent explores. Treat
`--max-budget` as the hard control and record the actual spend per run before
quoting a price. At 50 runs/month, `standard` alone is $500–1000 in model spend
before compute.

## Phase 3 — Safe integration design (if/when approved)

1. **Separate service, not the worker.** A dedicated runner image with Docker
   (or a Kubernetes Job with a `docker` sidecar / DinD) consumes a new queue
   (`strix_jobs`). The scanner worker never gains a Docker socket.
2. **Clean checkout only.** Export the stored archive into a throw-away
   directory owned by the job; never mount the customer's working tree. Strix
   may modify files — the directory is deleted afterwards and any diff is kept
   as evidence, never applied.
3. **Authorisation gate.** Reuse the assessment authorisation model: written
   statement, allowlisted staging hosts, human approval, and a stored target
   list. URLs outside the allowlist are refused before invocation.
4. **No live production targets.** Only staging environments registered by the
   workspace owner; no third-party hosts; no credential attacks (Strix's
   `--instruction` must not carry customer credentials).
5. **Hard caps.** `--max-budget`, `--max-turns`, wall-clock timeout, CPU/memory
   limits, and cancellation that terminates the container.
6. **Results.** Parse `findings.sarif` into the existing finding model with
   `scanner = "strix"`, `confidence = "medium"`, and a distinct
   `metadata.verification = "agent_validated"`. Strix's own claim of exploit
   validation is recorded, **not** promoted to VibeCheck-verified until a human
   reproduces it.
7. **Audit.** Store the full run directory as a raw artifact beside the scan,
   log the prompt/model/budget, and never copy provider keys into logs.
8. **Frontend.** Engine entry shows: availability (Docker + LLM configured),
   engine health, eligibility (project has an authorised staging target),
   estimated cost envelope, last run status, and results. The start button is
   disabled — with the reason — whenever the runner is not configured.

## Phase 4 — Unified findings mapping

| Strix / SARIF field | VibeCheck column |
| --- | --- |
| `ruleId` | `rule_id` (`strix:<ruleId>`) |
| `message.text` / markdown title | `title`, `description` |
| `level` / `properties.severity` | `severity` (kept as reported; `metadata.severity_source = scanner`) |
| `locations[0].physicalLocation.artifactLocation.uri` | `file_path` |
| `region.startLine` / `endLine` | `line_start` / `line_end` |
| `properties.cwe` / tags | `metadata.cwe` |
| `fingerprints` / computed | `fingerprint` (dedupe key; VibeCheck computes its own) |
| evidence markdown + request/response transcript | `finding_evidence` (`kind = "strix_trace"`), redacted |
| agent's exploit claim | `metadata.verification = "agent_validated"`, `confidence = medium` |
| assessment id | `scan_id` of the Strix run |

AI-generated or agent-validated claims stay `ai_hypothesis`/`agent_validated`
until a human marks them verified — the existing triage rule that refuses to mark
a hypothesis as `verified` already enforces this shape.

## Phase 5 — Frontend (design only, not built)

An optional engine card on `/app/scans/new` and the project page, plus a run
panel showing availability, configuration, health, eligibility, cost envelope,
results and errors. Because the runner is not configured here, **no button is
rendered** — the card would report the blocker instead. This matches the rule
"do not show a working button if the backend is not configured".

## Phase 6 — Recommendation

**B. Integrate after the existing scanner engine is stable.**

Concrete blockers today, in order:

1. **No Docker on the worker** (verified: `docker` is not installed in this
   environment; the deployment target is a process-based worker). Strix cannot
   start its sandbox. → BLOCKED.
2. **Paid model inference is mandatory.** VibeCheck currently runs with zero
   model spend; Strix would introduce $2–60 per run with no free path. →
   BLOCKED by cost policy, not by capability.
3. **Active exploitation conflicts with the product's safety contract.**
   Everything shipped so far is passive and non-destructive. Strix must be
   gated behind explicit staging authorisation enforced by a separate runner.

What to do first (already done in this change): finish and prove the static
engine — Trivy, Checkov, Syft integrated, executed and tested; partial-result
semantics; real evidence. Once that is stable in production for a release
cycle, a Strix runner can be added without reworking the registry, findings,
evidence or console.
