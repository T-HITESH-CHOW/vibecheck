# Open-source security engines

The scanner registry (`backend/app/scanners/registry.py`) is the only place a
tool can be named. A request may select a kind; it may never supply an argv, a
path or an executable. Adapters build arguments from validated values, run
without a shell, and return the same `ScannerRun` shape, so `engine.py`, the
worker, the API and the console do not change per engine.

## Integration matrix (verified on this machine)

| Engine | Implemented | In registry | Executable here | Queued by worker | Findings normalised | Evidence | Console |
| --- | --- | --- | --- | --- | --- | --- | --- |
| native_secrets (built-in) | yes | yes | yes | yes | yes | redacted snippet | yes |
| static_checks (built-in) | yes | yes | yes | yes | yes | redacted snippet | yes |
| Semgrep 1.182.1 | yes | yes | yes | yes | yes | code context | yes |
| Gitleaks 8.30.1 | yes | yes | yes | yes | yes | redacted match | yes |
| OSV-Scanner 2.7.1 | yes | yes | yes (network to OSV API) | yes | yes | advisory ids | yes |
| Trivy 0.76.2 | yes (new) | yes | **yes** | yes | yes | IaC lines | yes |
| Checkov 3.4.5 | yes (new) | yes | **yes** | yes | yes | IaC code block | yes |
| Syft 1.57.1 | yes (new) | yes | **yes** | yes | SBOM, no findings | component inventory | yes |

OSV-Scanner is present in the registry but was not installed at audit time; it is
reported as `skipped` and the run becomes PARTIAL. That is the designed
behaviour, not a failure of the integration.

## Upstream projects, licences and pins

| Project | Canonical repository | Licence | Commercial use | Pin |
| --- | --- | --- | --- | --- |
| Semgrep | https://github.com/semgrep/semgrep | LGPL-2.1 | yes, as a separate process | 1.182.1 |
| Gitleaks | https://github.com/gitleaks/gitleaks | MIT | yes | 8.30.1 |
| OSV-Scanner | https://github.com/google/osv-scanner | Apache-2.0 | yes | 2.7.1 |
| Trivy | https://github.com/aquasecurity/trivy | Apache-2.0 | yes | 0.76.2 |
| Checkov | https://github.com/bridgecrewio/checkov | Apache-2.0 | yes | 3.4.5 |
| Syft | https://github.com/anchore/syft | Apache-2.0 | yes | 1.57.1 |

No engine is linked into the application; each is an isolated binary (or Python
module) executed as a child process, which keeps LGPL obligations at the
process boundary and avoids any code copying.

### Release integrity

Downloaded on Windows amd64 and verified against the publisher's checksum file
before extraction into `backend/.tools`:

| Artifact | SHA-256 (published = computed) |
| --- | --- |
| `trivy_0.76.2_windows-64bit.zip` | `691f737a7e5566a673c3a74dab9160552ec32101e953b659e5c77443d16dddb6` |
| `syft_1.57.1_windows_amd64.zip` | `3a01fe865076bb548352195b77e88fa4649277861ea458efe165c3a810b6dcc7` |
| `gitleaks_8.30.1_windows_x64.zip` | `d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e` |
| `osv-scanner_windows_amd64.exe` (2.7.1) | `7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800` |

Checkov is installed from PyPI (`checkov==3.4.5`, Apache-2.0). Pin it in the
image build; `SCANNER_BIN` still takes precedence for a vendored binary.

## What each new engine adds

* **Trivy** — infrastructure misconfiguration and secret scanning for Dockerfile,
  Kubernetes, Terraform and cloud templates. Runs fully offline: the scan uses
  the embedded checks bundle, `--skip-db-update`, and a private cache directory.
  Its vulnerability scanner is intentionally *not* enabled — that would require
  downloading a database at scan time, and dependency CVEs are already covered
  by OSV-Scanner.
* **Checkov** — IaC policy checks (Dockerfile, Kubernetes, Terraform,
  CloudFormation, Helm, GitHub Actions). Complements Trivy's Kubernetes-oriented
  checks with policy breadth; duplicate rule hits are kept from both engines
  because their rule ids and guidance differ.
* **Syft** — the SBOM. It produces **no findings by design**: an inventory
  proves what is installed, not what is vulnerable. The SBOM is stored as raw
  scanner output (`store_scanner_output`) for audit and future matching.

## Execution model

`app/scanners/adapters/process.py` is the single execution harness:

* argv is built by the adapter from fixed flags plus the validated root path;
* `shell=False`, `cwd` set to the extracted source tree;
* the child environment is an allowlist (`PATH`, `SYSTEMROOT`, Windows profile
  pointers, a private `HOME`/`TMP`). Supabase keys, provider keys and GitHub
  installation tokens are never inherited;
* telemetry and update checks are disabled (`TRIVY_NO_PROGRESS`,
  `SYFT_CHECK_FOR_APP_UPDATE`, `CHECKOV_NO_UPDATE`, `CI=1`);
* per-run timeout from `ScanOptions.budget()` (light 120 s / standard 300 s /
  deep 900 s), capped by `SCANNER_TIMEOUT_SECONDS`;
* cancellation is checked before start, and a cancelled run records
  `cancelled` rather than an empty result;
* stdout is capped at 32 MiB and parsed tolerantly (a banner before the JSON
  body is tolerated);
* the temporary `HOME` is removed after every run.

Resource limits: the worker isolates each engine in its own process with a hard
timeout, a bounded output capture and a per-scan temporary directory that is
deleted in `finally`. CPU/memory rlimits are not applied on Windows; on Linux
deployments run the adapter under a container or `systemd` slice if you need a
hard memory ceiling.

## Findings model

Every finding keeps `scanner`, `scanner_version`, `rule_id`, severity,
confidence, `file_path`, `line_start`/`line_end`, `affected_component`,
`remediation`, redacted evidence and a stable fingerprint. CWE and CVE
references, the scanner-reported severity source, the IaC check type and the
original target are stored in `metadata` (`cwe`, `cve`, `severity_source`,
`check_type`, `target`) — the findings table has no dedicated columns, so this
is additive and does not require a schema migration.

Distinct signals stay distinct:

* `severity` is what the scanner said (or `default` when it said nothing —
  recorded as `metadata.severity_source`);
* `confidence` is the engine's determinism (IaC policy hits are `high`);
* VibeCheck risk priority remains a separate computed value; no engine output
  is promoted to "exploitable".

Deduplication uses the existing fingerprint (scanner + rule + file + line +
title) with `on_conflict=project_id,fingerprint`; the original scanner rows are
preserved, so two engines reporting the same issue remain two evidence records.

## Partial assessments

`ScanCoverage` now carries `partial` and `partial_reason`. The engine sets them
when at least one engine ran and at least one failed or timed out. Successful
findings are still persisted; the scan page shows a "Partial result" banner and
the gaps are listed in `coverage.limitations`. A missing engine is `skipped`,
and a run with no successful engine is reported as having produced no scanner
evidence.

## Deployment requirements

1. Vendored binaries in `SCANNER_BIN` (default `./backend/.tools`), or on `PATH`:
   `trivy`, `syft`, `gitleaks`, `osv-scanner`, `semgrep`, and `checkov`
   (binary or `python -m checkov.main`).
2. Linux images: use the official release tarballs (same pins) or the official
   containers run as a subprocess with the source mounted read-only. Do not run
   scanners as root.
3. No new application environment variables are required. `SCANNER_BIN` and
   `SCANNER_TIMEOUT_SECONDS` already control location and budget.
4. OSV-Scanner needs outbound HTTPS to `api.osv.dev`. Trivy, Checkov and Syft
   run offline in this configuration.

## Verified execution (this machine)

```
STATUS trivy   available=True version 0.76.2
STATUS checkov available=True version 3.4.5
STATUS syft    available=True version 1.57.1
TOOL trivy   ran 22 findings
TOOL checkov ran 22 findings
TOOL syft    ran 0 findings (2 components inventoried)
partial: False
```

Against `backend/tests/fixtures/deepstack` (a deliberately weak Dockerfile,
Kubernetes manifest, requirements.txt and source file). Tests in
`backend/tests/test_deep_engines.py` re-run these binaries and skip cleanly when
one is not installed.
