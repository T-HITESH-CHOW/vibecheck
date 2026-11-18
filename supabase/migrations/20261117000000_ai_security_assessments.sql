/* AI security assessments.
 *
 * One row per assessment run, plus the items it produced and an audit trail for
 * every validation request that was attempted or refused. The worker claims
 * queued rows with claim_ai_security_assessments (FOR UPDATE SKIP LOCKED), so
 * the existing scanner worker can run assessments without new infrastructure.
 *
 * Classification is stored per item and is constrained, because promoting an AI
 * hypothesis to confirmed evidence must be impossible by accident.
 */

create table if not exists public.ai_security_assessments (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  project_id uuid not null references public.projects (id) on delete cascade,
  source_id uuid references public.project_sources (id) on delete set null,
  title text not null,
  status text not null default 'queued'
    check (status in ('queued', 'awaiting_approval', 'running', 'completed', 'failed', 'cancelled')),
  ai_enabled boolean not null default true,
  scope jsonb not null default '{}'::jsonb,
  authorization jsonb not null default '{}'::jsonb,
  progress jsonb not null default '{}'::jsonb,
  summary jsonb,
  error_message text,
  requested_by uuid references auth.users (id) on delete set null,
  locked_by text,
  locked_at timestamptz,
  started_at timestamptz,
  finished_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists ai_security_assessments_workspace_idx
  on public.ai_security_assessments (workspace_id, created_at desc);
create index if not exists ai_security_assessments_queue_idx
  on public.ai_security_assessments (status, created_at);

create table if not exists public.ai_assessment_items (
  id uuid primary key default gen_random_uuid(),
  assessment_id uuid not null references public.ai_security_assessments (id) on delete cascade,
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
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
  severity text,
  evidence_refs jsonb not null default '[]'::jsonb,
  file_refs jsonb not null default '[]'::jsonb,
  finding_refs jsonb not null default '[]'::jsonb,
  remediation text,
  status text not null default 'open'
    check (status in ('open', 'accepted', 'dismissed', 'verified', 'remediated')),
  created_at timestamptz not null default now()
);

create index if not exists ai_assessment_items_assessment_idx
  on public.ai_assessment_items (assessment_id, classification);

create table if not exists public.ai_assessment_validations (
  id uuid primary key default gen_random_uuid(),
  assessment_id uuid not null references public.ai_security_assessments (id) on delete cascade,
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  method text not null,
  url text not null,
  status_code integer,
  allowed boolean not null default false,
  reason text,
  result jsonb,
  created_at timestamptz not null default now()
);

create index if not exists ai_assessment_validations_assessment_idx
  on public.ai_assessment_validations (assessment_id, created_at);

alter table public.ai_security_assessments enable row level security;
alter table public.ai_assessment_items enable row level security;
alter table public.ai_assessment_validations enable row level security;

drop policy if exists ai_security_assessments_read on public.ai_security_assessments;
create policy ai_security_assessments_read on public.ai_security_assessments
  for select using (public.is_workspace_member(workspace_id));

drop policy if exists ai_security_assessments_insert on public.ai_security_assessments;
create policy ai_security_assessments_insert on public.ai_security_assessments
  for insert with check (
    public.has_workspace_role(
      workspace_id, array['owner', 'admin', 'analyst', 'developer']::text[]
    )
  );

drop policy if exists ai_security_assessments_update on public.ai_security_assessments;
create policy ai_security_assessments_update on public.ai_security_assessments
  for update using (
    public.has_workspace_role(
      workspace_id, array['owner', 'admin', 'analyst', 'developer']::text[]
    )
  );

drop policy if exists ai_assessment_items_read on public.ai_assessment_items;
create policy ai_assessment_items_read on public.ai_assessment_items
  for select using (public.is_workspace_member(workspace_id));

drop policy if exists ai_assessment_items_update on public.ai_assessment_items;
create policy ai_assessment_items_update on public.ai_assessment_items
  for update using (
    public.has_workspace_role(
      workspace_id, array['owner', 'admin', 'analyst', 'developer']::text[]
    )
  );

drop policy if exists ai_assessment_validations_read on public.ai_assessment_validations;
create policy ai_assessment_validations_read on public.ai_assessment_validations
  for select using (public.is_workspace_member(workspace_id));

create or replace function public.claim_ai_security_assessments(
  p_worker text,
  p_limit integer default 1
)
returns setof public.ai_security_assessments
language plpgsql
security definer
set search_path = public
as $$
begin
  return query
  with picked as (
    select a.id
    from public.ai_security_assessments a
    where a.status = 'queued'
    order by a.created_at asc
    for update skip locked
    limit greatest(1, least(p_limit, 4))
  )
  update public.ai_security_assessments a
  set status = 'running',
      locked_by = p_worker,
      locked_at = now(),
      started_at = coalesce(a.started_at, now())
  from picked
  where a.id = picked.id
  returning a.*;
end;
$$;

create or replace function public.requeue_stale_ai_security_assessments(p_minutes integer default 15)
returns integer
language plpgsql
security definer
set search_path = public
as $$
declare
  v_count integer;
begin
  update public.ai_security_assessments
  set status = 'queued', locked_by = null, locked_at = null
  where status = 'running'
    and locked_at < now() - make_interval(mins => p_minutes);

  get diagnostics v_count = row_count;
  return v_count;
end;
$$;

revoke all on function public.claim_ai_security_assessments(text, integer) from anon, authenticated;
revoke all on function public.requeue_stale_ai_security_assessments(integer) from anon, authenticated;
