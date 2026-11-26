/* Workspace AI consent, activation and usage.
 *
 * Additive only. Nothing here touches the scan quota: AI usage is tracked in its
 * own tables and can never consume, refund or block a security scan.
 *
 * Design notes:
 *  - One settings row per workspace, created on first use.
 *  - Consent is a separate append-only table. A settings row cannot claim consent
 *    that has no matching consent record.
 *  - Activation jobs are unique per workspace while open, so a repeated click
 *    cannot queue a second configuration.
 *  - Usage is append-only; limits are enforced by the service, but the rows are
 *    the evidence that they were.
 */

create table if not exists public.workspace_ai_settings (
  workspace_id uuid primary key references public.workspaces (id) on delete cascade,
  status text not null default 'disabled'
    check (status in (
      'disabled', 'activating', 'active', 'needs_attention',
      'no_eligible_model', 'unavailable'
    )),
  status_reason text,
  enabled_by uuid references auth.users (id) on delete set null,
  enabled_at timestamptz,
  disabled_by uuid references auth.users (id) on delete set null,
  disabled_at timestamptz,
  consent_id uuid,
  -- The model route the gateway actually confirmed during activation. Never a
  -- model id the browser supplied.
  active_model_key text,
  active_provider text,
  last_health_at timestamptz,
  last_health_ok boolean,
  last_health_detail text,
  daily_request_limit integer not null default 100 check (daily_request_limit >= 0),
  max_request_chars integer not null default 8000 check (max_request_chars > 0),
  updated_at timestamptz not null default now()
);

create table if not exists public.workspace_ai_consent (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  accepted_by uuid not null references auth.users (id) on delete cascade,
  consent_version text not null,
  terms_version text not null,
  accepted_at timestamptz not null default now()
);

create index if not exists workspace_ai_consent_workspace_idx
  on public.workspace_ai_consent (workspace_id, accepted_at desc);

/* One open activation job per workspace. The partial unique index is what makes
 * repeated clicks idempotent at the database level, not just in Python. */
create table if not exists public.workspace_ai_activation_jobs (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  requested_by uuid references auth.users (id) on delete set null,
  status text not null default 'queued'
    check (status in ('queued', 'running', 'completed', 'failed', 'cancelled')),
  stage text,
  steps jsonb not null default '[]'::jsonb,
  result jsonb,
  error_message text,
  attempts integer not null default 0 check (attempts >= 0),
  created_at timestamptz not null default now(),
  started_at timestamptz,
  finished_at timestamptz
);

create unique index if not exists workspace_ai_activation_jobs_open_idx
  on public.workspace_ai_activation_jobs (workspace_id)
  where status in ('queued', 'running');

create index if not exists workspace_ai_activation_jobs_workspace_idx
  on public.workspace_ai_activation_jobs (workspace_id, created_at desc);

create table if not exists public.workspace_ai_usage (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  task text not null,
  model_key text,
  provider text,
  status text not null check (status in ('ok', 'failed', 'rejected', 'no_model')),
  latency_ms integer,
  prompt_tokens integer,
  completion_tokens integer,
  -- Null unless the upstream reported real numbers. Never estimated.
  usage_reported boolean not null default false,
  error_kind text,
  request_chars integer,
  created_at timestamptz not null default now()
);

create index if not exists workspace_ai_usage_workspace_day_idx
  on public.workspace_ai_usage (workspace_id, created_at desc);

/* The reviewed allowlist, persisted so a deployment can show why a model is or
 * is not selectable. The Python policy is authoritative; this table is the
 * auditable record of the review that produced it. */
create table if not exists public.ai_provider_allowlist (
  provider text not null,
  model text not null,
  auth_requirement text not null,
  free_category text not null,
  terms_review text not null,
  third_party_permission text not null,
  capabilities text[] not null default '{}',
  context_chars integer,
  last_verified_at timestamptz,
  availability text not null default 'unverified',
  approved boolean not null default false,
  notes text,
  source_url text,
  primary key (provider, model)
);

/* ------------------------------------------------------------------ RLS --- */

alter table public.workspace_ai_settings enable row level security;
alter table public.workspace_ai_consent enable row level security;
alter table public.workspace_ai_activation_jobs enable row level security;
alter table public.workspace_ai_usage enable row level security;
alter table public.ai_provider_allowlist enable row level security;

/* Members may read their own workspace's AI state; only owners may write.
 * The backend uses the service role for writes, after checking the role with the
 * caller's own token, so these policies are defence in depth rather than the
 * only gate. */
create policy workspace_ai_settings_read on public.workspace_ai_settings
  for select using (public.is_workspace_member(workspace_id));

create policy workspace_ai_settings_write on public.workspace_ai_settings
  for update using (public.has_workspace_role(workspace_id, array['owner']))
  with check (public.has_workspace_role(workspace_id, array['owner']));

create policy workspace_ai_consent_read on public.workspace_ai_consent
  for select using (public.is_workspace_member(workspace_id));

create policy workspace_ai_consent_insert on public.workspace_ai_consent
  for insert with check (
    public.has_workspace_role(workspace_id, array['owner'])
    and accepted_by = auth.uid()
  );

create policy workspace_ai_jobs_read on public.workspace_ai_activation_jobs
  for select using (public.is_workspace_member(workspace_id));

create policy workspace_ai_usage_read on public.workspace_ai_usage
  for select using (public.is_workspace_member(workspace_id));

-- The allowlist is public read-only reference data; it contains no secrets.
create policy ai_provider_allowlist_read on public.ai_provider_allowlist
  for select using (true);

/* ----------------------------------------------------------------- grants -- */

grant select on public.workspace_ai_settings to authenticated;
grant select on public.workspace_ai_consent to authenticated;
grant select on public.workspace_ai_activation_jobs to authenticated;
grant select on public.workspace_ai_usage to authenticated;
grant select on public.ai_provider_allowlist to authenticated;
