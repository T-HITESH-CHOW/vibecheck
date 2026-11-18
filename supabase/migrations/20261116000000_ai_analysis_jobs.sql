/* AI analysis jobs.
 *
 * One row per AI task queued from the console. The worker claims rows with
 * claim_ai_jobs (FOR UPDATE SKIP LOCKED), so two workers never analyse the same
 * finding twice. Row-level security keeps every row inside its workspace; the
 * API reads with the caller's JWT and the worker writes with the service role.
 */

create table if not exists public.ai_analysis_jobs (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  project_id uuid not null references public.projects (id) on delete cascade,
  finding_id uuid not null references public.findings (id) on delete cascade,
  task text not null check (task in (
    'finding_explanation', 'finding_correlation', 'code_review', 'remediation',
    'report_generation', 'executive_summary', 'plan_refinement'
  )),
  status text not null default 'queued'
    check (status in ('queued', 'running', 'completed', 'failed', 'cancelled')),
  attempts integer not null default 0,
  provider text,
  model text,
  routing jsonb,
  attempts_log jsonb,
  result jsonb,
  error_message text,
  latency_ms integer,
  prompt_tokens integer,
  completion_tokens integer,
  cost_usd numeric(12, 6),
  requested_by uuid references auth.users (id) on delete set null,
  locked_by text,
  locked_at timestamptz,
  started_at timestamptz,
  finished_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists ai_analysis_jobs_workspace_idx
  on public.ai_analysis_jobs (workspace_id, created_at desc);
create index if not exists ai_analysis_jobs_queue_idx
  on public.ai_analysis_jobs (status, created_at);
create index if not exists ai_analysis_jobs_finding_idx
  on public.ai_analysis_jobs (finding_id);

alter table public.ai_analysis_jobs enable row level security;

drop policy if exists ai_analysis_jobs_read on public.ai_analysis_jobs;
create policy ai_analysis_jobs_read on public.ai_analysis_jobs
  for select using (public.is_workspace_member(workspace_id));

drop policy if exists ai_analysis_jobs_insert on public.ai_analysis_jobs;
create policy ai_analysis_jobs_insert on public.ai_analysis_jobs
  for insert with check (
    public.has_workspace_role(
      workspace_id, array['owner', 'admin', 'analyst', 'developer']::text[]
    )
  );

drop policy if exists ai_analysis_jobs_update on public.ai_analysis_jobs;
create policy ai_analysis_jobs_update on public.ai_analysis_jobs
  for update using (
    public.has_workspace_role(
      workspace_id, array['owner', 'admin', 'analyst', 'developer']::text[]
    )
  );

create or replace function public.claim_ai_jobs(p_worker text, p_limit integer default 2)
returns setof public.ai_analysis_jobs
language plpgsql
security definer
set search_path = public
as $$
begin
  return query
  with picked as (
    select j.id
    from public.ai_analysis_jobs j
    where j.status = 'queued'
      and j.attempts < 3
    order by j.created_at asc
    for update skip locked
    limit greatest(1, least(p_limit, 10))
  )
  update public.ai_analysis_jobs j
  set status = 'running',
      locked_by = p_worker,
      locked_at = now(),
      started_at = coalesce(j.started_at, now()),
      attempts = j.attempts + 1
  from picked
  where j.id = picked.id
  returning j.*;
end;
$$;

create or replace function public.requeue_stale_ai_jobs(p_minutes integer default 10)
returns integer
language plpgsql
security definer
set search_path = public
as $$
declare
  v_count integer;
begin
  update public.ai_analysis_jobs
  set status = 'queued', locked_by = null, locked_at = null
  where status = 'running'
    and locked_at < now() - make_interval(mins => p_minutes)
    and attempts < 3;

  get diagnostics v_count = row_count;
  return v_count;
end;
$$;

revoke all on function public.claim_ai_jobs(text, integer) from anon, authenticated;
revoke all on function public.requeue_stale_ai_jobs(integer) from anon, authenticated;
