-- VibeCheck V2: OmniRoute plans, Living Security Contracts, verification and receipts.
--
-- Additive only. Nothing here changes or drops a V1 table.
-- Reads are scoped to workspace members; every write goes through the backend
-- with the service role after the backend has re-checked membership. There is
-- deliberately no insert/update policy for authenticated clients.
--
-- Rollback: see 20261109000002_v2_omniroute.down.sql

/* ------------------------------------------------------- security contracts */

create table if not exists public.security_contracts (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  project_id uuid references public.projects (id) on delete cascade,
  name text not null check (char_length(name) between 3 and 120),
  description text,
  status text not null default 'draft' check (status in ('draft', 'approved', 'archived')),
  current_version integer not null default 1 check (current_version >= 1),
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists security_contracts_workspace_idx
  on public.security_contracts (workspace_id, created_at desc);
create index if not exists security_contracts_project_idx
  on public.security_contracts (project_id);

create table if not exists public.security_contract_versions (
  id uuid primary key default gen_random_uuid(),
  contract_id uuid not null references public.security_contracts (id) on delete cascade,
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  project_id uuid references public.projects (id) on delete cascade,
  version integer not null check (version >= 1),
  status text not null default 'draft' check (status in ('draft', 'approved', 'archived')),
  requirements_count integer not null default 0 check (requirements_count >= 0),
  created_by uuid references auth.users (id) on delete set null,
  approved_by uuid references auth.users (id) on delete set null,
  approved_at timestamptz,
  created_at timestamptz not null default now(),
  unique (contract_id, version)
);

create index if not exists contract_versions_workspace_idx
  on public.security_contract_versions (workspace_id, approved_at desc);

create table if not exists public.security_requirements (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  contract_version_id uuid not null references public.security_contract_versions (id) on delete cascade,
  key text not null check (key ~ '^[a-z][a-z0-9_.-]{2,59}$'),
  category text not null,
  title text not null,
  statement text not null,
  severity text not null default 'high' check (severity in ('critical', 'high', 'medium', 'low')),
  component_globs text[] not null default '{}',
  scenario text,
  sort_order integer not null default 0,
  created_at timestamptz not null default now(),
  unique (contract_version_id, key)
);

create index if not exists security_requirements_version_idx
  on public.security_requirements (contract_version_id, sort_order);

/* An approved version is immutable: both updates and deletes are refused. */
create or replace function public.guard_approved_contract_version()
returns trigger
language plpgsql
as $$
begin
  if old.status = 'approved' then
    raise exception 'An approved contract version is immutable; create a new version instead.';
  end if;
  return coalesce(new, old);
end;
$$;

drop trigger if exists contract_versions_immutable on public.security_contract_versions;
create trigger contract_versions_immutable
  before update or delete on public.security_contract_versions
  for each row execute function public.guard_approved_contract_version();

drop trigger if exists security_contracts_touch on public.security_contracts;
create trigger security_contracts_touch before update on public.security_contracts
  for each row execute function public.touch_updated_at();

/* -------------------------------------------------------------- omni plans */

create table if not exists public.omniroute_plans (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  project_id uuid not null references public.projects (id) on delete cascade,
  contract_version_id uuid references public.security_contract_versions (id) on delete set null,
  objective text not null default '',
  plan jsonb not null,
  source text not null default 'deterministic',
  status text not null default 'planned'
    check (status in ('planned', 'running', 'completed', 'failed', 'cancelled')),
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now()
);

create index if not exists omniroute_plans_workspace_idx
  on public.omniroute_plans (workspace_id, created_at desc);
create index if not exists omniroute_plans_project_idx
  on public.omniroute_plans (project_id, created_at desc);

create table if not exists public.omniroute_executions (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  plan_id uuid not null references public.omniroute_plans (id) on delete cascade,
  step_id text not null,
  tool text not null,
  status text not null
    check (status in ('queued', 'running', 'completed', 'failed', 'timeout', 'skipped', 'duplicate', 'cancelled')),
  attempts integer not null default 0,
  duration_ms integer,
  detail text,
  evidence jsonb,
  error_message text,
  idempotency_key text not null unique,
  started_at timestamptz,
  finished_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists omniroute_executions_plan_idx
  on public.omniroute_executions (plan_id, created_at);

/* ------------------------------------------------------------ verification */

create table if not exists public.contract_verification_runs (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  project_id uuid not null references public.projects (id) on delete cascade,
  contract_version_id uuid references public.security_contract_versions (id) on delete set null,
  kind text not null default 'tenant_isolation_proof',
  status text not null default 'completed'
    check (status in ('pending', 'running', 'completed', 'failed', 'cancelled')),
  fixture_version text,
  summary jsonb,
  initiated_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  completed_at timestamptz
);

create index if not exists contract_verification_runs_workspace_idx
  on public.contract_verification_runs (workspace_id, created_at desc);

create table if not exists public.contract_verification_results (
  id uuid primary key default gen_random_uuid(),
  run_id uuid not null references public.contract_verification_runs (id) on delete cascade,
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  requirement_id uuid references public.security_requirements (id) on delete set null,
  requirement_key text,
  scenario_key text not null,
  status text not null check (status in ('passed', 'failed', 'error', 'skipped')),
  expected text,
  actual text,
  evidence jsonb,
  error_detail text,
  created_at timestamptz not null default now()
);

create index if not exists contract_verification_results_run_idx
  on public.contract_verification_results (run_id);

create table if not exists public.security_receipts (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  project_id uuid not null references public.projects (id) on delete cascade,
  verification_run_id uuid references public.contract_verification_runs (id) on delete cascade,
  contract_version_id uuid references public.security_contract_versions (id) on delete set null,
  commit_ref text,
  payload jsonb not null,
  created_at timestamptz not null default now()
);

create index if not exists security_receipts_project_idx
  on public.security_receipts (project_id, created_at desc);

/* ---------------------------------------------------------------- github */

create table if not exists public.github_change_events (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  project_id uuid references public.projects (id) on delete cascade,
  delivery_id text not null,
  event text not null,
  action text,
  repository text not null,
  ref text,
  commit_sha text,
  changed_files text[] not null default '{}',
  impact jsonb,
  status text not null default 'received'
    check (status in ('received', 'recorded', 'processed', 'failed')),
  error_message text,
  received_at timestamptz not null default now(),
  processed_at timestamptz,
  unique (workspace_id, delivery_id)
);

create index if not exists github_change_events_workspace_idx
  on public.github_change_events (workspace_id, received_at desc);

create table if not exists public.framework_detections (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  project_id uuid not null references public.projects (id) on delete cascade,
  source_id uuid references public.project_sources (id) on delete set null,
  frameworks jsonb not null default '[]'::jsonb,
  detected_at timestamptz not null default now()
);

create index if not exists framework_detections_project_idx
  on public.framework_detections (project_id, detected_at desc);

/* -------------------------------------------------------------------- RLS */

alter table public.security_contracts enable row level security;
alter table public.security_contract_versions enable row level security;
alter table public.security_requirements enable row level security;
alter table public.omniroute_plans enable row level security;
alter table public.omniroute_executions enable row level security;
alter table public.contract_verification_runs enable row level security;
alter table public.contract_verification_results enable row level security;
alter table public.security_receipts enable row level security;
alter table public.github_change_events enable row level security;
alter table public.framework_detections enable row level security;

drop policy if exists security_contracts_select on public.security_contracts;
create policy security_contracts_select on public.security_contracts
  for select to authenticated using (public.is_workspace_member(workspace_id));

drop policy if exists contract_versions_select on public.security_contract_versions;
create policy contract_versions_select on public.security_contract_versions
  for select to authenticated using (public.is_workspace_member(workspace_id));

drop policy if exists security_requirements_select on public.security_requirements;
create policy security_requirements_select on public.security_requirements
  for select to authenticated using (public.is_workspace_member(workspace_id));

drop policy if exists omniroute_plans_select on public.omniroute_plans;
create policy omniroute_plans_select on public.omniroute_plans
  for select to authenticated using (public.is_workspace_member(workspace_id));

drop policy if exists omniroute_executions_select on public.omniroute_executions;
create policy omniroute_executions_select on public.omniroute_executions
  for select to authenticated using (public.is_workspace_member(workspace_id));

drop policy if exists contract_verification_runs_select on public.contract_verification_runs;
create policy contract_verification_runs_select on public.contract_verification_runs
  for select to authenticated using (public.is_workspace_member(workspace_id));

drop policy if exists contract_verification_results_select on public.contract_verification_results;
create policy contract_verification_results_select on public.contract_verification_results
  for select to authenticated using (public.is_workspace_member(workspace_id));

drop policy if exists security_receipts_select on public.security_receipts;
create policy security_receipts_select on public.security_receipts
  for select to authenticated using (public.is_workspace_member(workspace_id));

drop policy if exists github_change_events_select on public.github_change_events;
create policy github_change_events_select on public.github_change_events
  for select to authenticated using (public.is_workspace_member(workspace_id));

drop policy if exists framework_detections_select on public.framework_detections;
create policy framework_detections_select on public.framework_detections
  for select to authenticated using (public.is_workspace_member(workspace_id));

grant select on public.security_contracts to authenticated;
grant select on public.security_contract_versions to authenticated;
grant select on public.security_requirements to authenticated;
grant select on public.omniroute_plans to authenticated;
grant select on public.omniroute_executions to authenticated;
grant select on public.contract_verification_runs to authenticated;
grant select on public.contract_verification_results to authenticated;
grant select on public.security_receipts to authenticated;
grant select on public.github_change_events to authenticated;
grant select on public.framework_detections to authenticated;
