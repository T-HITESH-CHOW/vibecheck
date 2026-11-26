/* AI Deception Security.
 *
 * One row per review of an authorised deception deployment, the items it
 * produced (deterministic first, AI hypotheses later) and one row per model
 * task that was attempted. Additive only: no existing table is altered and
 * nothing is dropped.
 *
 * Classification is constrained for the same reason as the security
 * assessments: a model hypothesis must not become "verified" by accident.
 */

create table if not exists public.deception_assessments (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  project_id uuid not null references public.projects (id) on delete cascade,
  title text not null,
  status text not null default 'reviewed'
    check (status in ('reviewed', 'analysing', 'completed', 'failed', 'cancelled')),
  environment text,
  scope jsonb not null default '{}'::jsonb,
  authorization jsonb not null default '{}'::jsonb,
  configuration jsonb not null default '{}'::jsonb,
  coverage jsonb not null default '{}'::jsonb,
  error_message text,
  requested_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  started_at timestamptz,
  finished_at timestamptz
);

create index if not exists deception_assessments_workspace_idx
  on public.deception_assessments (workspace_id, created_at desc);
create index if not exists deception_assessments_project_idx
  on public.deception_assessments (project_id, created_at desc);

create table if not exists public.deception_items (
  id uuid primary key default gen_random_uuid(),
  assessment_id uuid not null references public.deception_assessments (id) on delete cascade,
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  origin text not null check (origin in ('deterministic', 'ai')),
  category text not null,
  kind text not null,
  classification text not null check (classification in (
    'scanner_confirmed', 'independently_verified', 'ai_hypothesis',
    'needs_human_verification', 'remediated'
  )),
  verification text,
  title text not null,
  detail text,
  confidence text,
  severity text check (severity in ('critical', 'high', 'medium', 'low', 'info')),
  evidence_refs jsonb not null default '[]'::jsonb,
  remediation text,
  status text not null default 'open'
    check (status in ('open', 'accepted', 'dismissed', 'verified', 'remediated')),
  created_at timestamptz not null default now()
);

create index if not exists deception_items_assessment_idx
  on public.deception_items (assessment_id, origin, severity);

create table if not exists public.deception_ai_sessions (
  id uuid primary key default gen_random_uuid(),
  assessment_id uuid not null references public.deception_assessments (id) on delete cascade,
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  task text not null,
  status text not null
    check (status in ('completed', 'skipped', 'failed', 'insufficient_evidence')),
  provider text,
  model text,
  latency_ms integer,
  prompt_tokens integer,
  completion_tokens integer,
  summary text,
  detail text,
  labels jsonb not null default '[]'::jsonb,
  unsupported_refs jsonb not null default '[]'::jsonb,
  routing jsonb,
  attempts jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists deception_ai_sessions_assessment_idx
  on public.deception_ai_sessions (assessment_id, created_at);

alter table public.deception_assessments enable row level security;
alter table public.deception_items enable row level security;
alter table public.deception_ai_sessions enable row level security;

drop policy if exists deception_assessments_read on public.deception_assessments;
create policy deception_assessments_read on public.deception_assessments
  for select using (public.is_workspace_member(workspace_id));

drop policy if exists deception_assessments_insert on public.deception_assessments;
create policy deception_assessments_insert on public.deception_assessments
  for insert with check (
    public.has_workspace_role(
      workspace_id, array['owner', 'admin', 'analyst', 'developer']::text[]
    )
  );

drop policy if exists deception_assessments_update on public.deception_assessments;
create policy deception_assessments_update on public.deception_assessments
  for update using (
    public.has_workspace_role(
      workspace_id, array['owner', 'admin', 'analyst', 'developer']::text[]
    )
  );

drop policy if exists deception_items_read on public.deception_items;
create policy deception_items_read on public.deception_items
  for select using (public.is_workspace_member(workspace_id));

drop policy if exists deception_items_update on public.deception_items;
create policy deception_items_update on public.deception_items
  for update using (
    public.has_workspace_role(
      workspace_id, array['owner', 'admin', 'analyst', 'developer']::text[]
    )
  );

drop policy if exists deception_ai_sessions_read on public.deception_ai_sessions;
create policy deception_ai_sessions_read on public.deception_ai_sessions
  for select using (public.is_workspace_member(workspace_id));
