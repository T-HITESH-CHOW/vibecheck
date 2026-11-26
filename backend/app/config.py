"""Runtime configuration.

Every value comes from the environment. Nothing is hard-coded and no secret
has a default. Names match the frontend's .env.example.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env(name: str, default: str = "") -> str:
    return (os.environ.get(name, default) or "").strip()


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    # Supabase
    supabase_url: str = field(default_factory=lambda: _env("SUPABASE_URL"))
    supabase_anon_key: str = field(default_factory=lambda: _env("SUPABASE_ANON_KEY"))
    supabase_service_role_key: str = field(
        default_factory=lambda: _env("SUPABASE_SERVICE_ROLE_KEY")
    )
    supabase_jwt_secret: str = field(
        default_factory=lambda: _env("SUPABASE_JWT_SECRET")
    )

    # Origins
    frontend_url: str = field(default_factory=lambda: _env("FRONTEND_URL"))
    # CORS allow-list, derived from FRONTEND_URL. More than one origin is normal:
    # the production site, a preview deployment and local development all call
    # the same backend, so the value accepts a comma-separated list.
    backend_public_url: str = field(
        default_factory=lambda: _env("BACKEND_PUBLIC_URL")
    )

    # AI gateway
    omniroute_base_url: str = field(default_factory=lambda: _env("OMNIROUTE_BASE_URL"))
    omniroute_api_key: str = field(default_factory=lambda: _env("OMNIROUTE_API_KEY"))
    omniroute_default_model: str = field(
        default_factory=lambda: _env("OMNIROUTE_DEFAULT_MODEL")
    )
    # Tasks the legacy single-gateway deployment is trusted for. Defaults to the
    # two things the application already used it for; widen with OMNIROUTE_TASKS.
    omniroute_tasks: tuple[str, ...] = field(
        default_factory=lambda: tuple(
            item.strip()
            for item in _env(
                "OMNIROUTE_TASKS", "plan_refinement,finding_explanation"
            ).split(",")
            if item.strip()
        )
    )

    # Multi-provider AI routing (see app/ai/registry.py). JSON, server-side only.
    ai_providers: str = field(default_factory=lambda: _env("AI_PROVIDERS"))
    ai_routing: str = field(default_factory=lambda: _env("AI_ROUTING"))
    ai_max_tokens: int = field(default_factory=lambda: _int("AI_MAX_TOKENS", 1200))
    ai_max_context_chars: int = field(
        default_factory=lambda: _int("AI_MAX_CONTEXT_CHARS", 12000)
    )
    ai_job_timeout_seconds: int = field(
        default_factory=lambda: _int("AI_JOB_TIMEOUT_SECONDS", 90)
    )
    ai_jobs_per_poll: int = field(default_factory=lambda: _int("AI_JOBS_PER_POLL", 2))
    ai_max_attempts: int = field(default_factory=lambda: _int("AI_MAX_ATTEMPTS", 2))

    # Keyless allowlist. A JSON array of reviewed provider/model entries; see
    # app/ai/eligibility.py. Empty is the safe default: no provider is approved
    # by installing the product, only by an operator completing a terms review.
    ai_keyless_allowlist: str = field(
        default_factory=lambda: _env("AI_KEYLESS_ALLOWLIST")
    )
    # Per-workspace limits. Free capacity is finite and shared, so these are
    # deliberately small and configurable, never "unlimited".
    ai_workspace_daily_limit: int = field(
        default_factory=lambda: _int("AI_WORKSPACE_DAILY_LIMIT", 100)
    )
    ai_workspace_hourly_limit: int = field(
        default_factory=lambda: _int("AI_WORKSPACE_HOURLY_LIMIT", 20)
    )
    ai_workspace_concurrency: int = field(
        default_factory=lambda: _int("AI_WORKSPACE_CONCURRENCY", 2)
    )
    ai_max_output_tokens: int = field(
        default_factory=lambda: _int("AI_MAX_OUTPUT_TOKENS", 900)
    )
    ai_request_timeout_seconds: int = field(
        default_factory=lambda: _int("AI_REQUEST_TIMEOUT_SECONDS", 60)
    )

    # GitHub App
    github_app_id: str = field(default_factory=lambda: _env("GITHUB_APP_ID"))
    github_app_slug: str = field(default_factory=lambda: _env("GITHUB_APP_SLUG"))
    github_private_key: str = field(
        default_factory=lambda: _env("GITHUB_PRIVATE_KEY")
    )
    github_webhook_secret: str = field(
        default_factory=lambda: _env("GITHUB_WEBHOOK_SECRET")
    )
    github_state_secret: str = field(
        default_factory=lambda: _env("GITHUB_STATE_SECRET")
    )

    # Storage and limits
    # Defaults to <repo>/backend/sources regardless of the process working
    # directory, so a source archive can never land in a nested, unignored path.
    source_storage_dir: str = field(
        default_factory=lambda: _env("SOURCE_STORAGE_DIR")
        or str(Path(__file__).resolve().parent.parent / "sources")
    )
    max_zip_bytes: int = field(default_factory=lambda: _int("MAX_ZIP_BYTES", 50 * 1024 * 1024))
    max_extracted_bytes: int = field(
        default_factory=lambda: _int("MAX_EXTRACTED_BYTES", 250 * 1024 * 1024)
    )
    max_file_count: int = field(default_factory=lambda: _int("MAX_FILE_COUNT", 20000))
    max_files: int = field(default_factory=lambda: _int("MAX_FILES", 20000))

    # Scanners
    scanner_bin: str = field(default_factory=lambda: _env("SCANNER_BIN", "./backend/.tools"))
    scanner_timeout_seconds: int = field(
        default_factory=lambda: _int("SCANNER_TIMEOUT_SECONDS", 300)
    )
    job_timeout_seconds: int = field(
        default_factory=lambda: _int("JOB_TIMEOUT_SECONDS", 600)
    )
    max_attempts: int = field(default_factory=lambda: _int("MAX_ATTEMPTS", 3))

    # Assessment scope
    # Off by default. When set, the SSRF guard permits loopback and private
    # addresses so an authorised test target on the local network can be
    # assessed. Cloud metadata endpoints stay blocked either way.
    allow_private_assessment_hosts: bool = field(
        default_factory=lambda: _env("ASSESSMENT_ALLOW_PRIVATE_HOSTS").lower()
        in {"1", "true", "yes", "on"}
    )

    # Worker
    worker_id: str = field(default_factory=lambda: _env("WORKER_ID", "worker-local"))
    worker_poll_seconds: int = field(
        default_factory=lambda: _int("WORKER_POLL_SECONDS", 3)
    )

    @property
    def frontend_origins(self) -> tuple[str, ...]:
        """Origins allowed to call this API from a browser.

        `FRONTEND_URL` accepts a comma-separated list so production, preview
        deployments and local development can all be listed explicitly. Each
        entry must be an http(s) origin; anything else is ignored rather than
        widened into a wildcard.
        """
        origins: list[str] = []
        for raw in self.frontend_url.replace(";", ",").split(","):
            value = raw.strip().rstrip("/")
            if not value:
                continue
            if not value.startswith(("http://", "https://")):
                continue
            if value not in origins:
                origins.append(value)
        return tuple(origins)

    @property
    def supabase_configured(self) -> bool:
        return bool(self.supabase_url and self.supabase_anon_key)

    @property
    def service_configured(self) -> bool:
        return bool(self.supabase_url and self.supabase_service_role_key)

    @property
    def omniroute_configured(self) -> bool:
        return bool(self.omniroute_base_url and self.omniroute_api_key)


settings = Settings()
