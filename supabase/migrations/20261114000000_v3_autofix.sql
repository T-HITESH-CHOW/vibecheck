-- VibeCheck V3: AutoFix proposals, pinned patches, validation results, pull requests
-- and AI reasoning sessions.
--
-- Additive only. Every write goes through the backend after it has re-checked
-- workspace membership with the caller's JWT; authenticated clients may read
-- their own workspace rows and nothing else. No service-role key reaches the
-- browser.
--
-- Rollback: see the commented statements at the bottom.

create table if not exists public.autofix_proposals (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  project_id uuid not null references public.projects (id) on delete cascade,
  finding_id uuid not null references public.findings (id) on delete cascade,
  source_id uuid references public.project_sources (id) on delete set null,
  status text not null default 'proposed' check (status in (
    'blocked', 'proposed', 'validation_failed', 'approved', 'rejected', 'failed',
    'pr_created', 'pr_closed', 'merged', 'verification_pending',
    'verified_resolved', 'still_present', 'regression_detected', 'verification_inconclusive'
  )),
  stage text,
  reason_code text,
  blocked_reason text,
  repository_owner text,
  repository_repo text,
  base_branch text,
  base_commit_sha text,
  proposal_commit_sha text,
  merged_commit_sha text,
  verification_scan_id uuid references public.scans (id) on delete set null,
  verification_status text,
  model text,
  prompt_version text,
  confidence text check (confidence in ('low', 'medium', 'high')),
  summary text,
  diff text,
  files jsonb not null default '[]'::jsonb,
  reasoning jsonb,
  generation jsonb,
  rejected_reason text,
  created_by uuid references auth.users (id) on delete set null,
  approved_by uuid references auth.users (id) on delete set null,
  approved_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists autofix_proposals_workspace_idx
  on public.autofix_proposals (workspace_id, created_at desc);
create index if not exists autofix_proposals_project_idx
  on public.autofix_proposals (project_id, created_at desc);
create index if not exists autofix_proposals_finding_idx
  on public.autofix_proposals (finding_id, created_at desc);

create table if not exists public.autofix_patches (
  id uuid primary key default gen_random_uuid(),
  proposal_id uuid not null references public.autofix_proposals (id) on delete cascade,
  file_path text not null,
  additions integer not null default 0,
  deletions integer not null default 0,
  original_sha256 text not null,
  original_content text,
  patched_content text,
  diff text not null,
  created_at timestamptz not null default now()
);

create index if not exists autofix_patches_proposal_idx
  on public.autofix_patches (proposal_id);

create table if not exists public.autofix_validations (
  id uuid primary key default gen_random_uuid(),
  proposal_id uuid not null references public.autofix_proposals (id) on delete cascade,
  check_name text not null,
  status text not null check (status in ('passed', 'failed', 'not_run')),
  detail text,
  created_at timestamptz not null default now()
);

create index if not exists autofix_validations_proposal_idx
  on public.autofix_validations (proposal_id, created_at);

create table if not exists public.autofix_pull_requests (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  project_id uuid not null references public.projects (id) on delete cascade,
  proposal_id uuid not null references public.autofix_proposals (id) on delete cascade,
  number integer not null,
  url text not null,
  branch text not null,
  base text,
  state text not null default 'open',
  merge_commit_sha text,
  detail jsonb,
  created_at timestamptz not null default now(),
  merged_at timestamptz,
  unique (proposal_id)
);

create index if not exists autofix_pull_requests_workspace_idx
  on public.autofix_pull_requests (workspace_id, created_at desc);

create table if not exists public.ai_reasoning_sessions (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  project_id uuid not null references public.projects (id) on delete cascade,
  finding_id uuid references public.findings (id) on delete cascade,
  kind text not null default 'finding' check (kind in ('finding', 'project')),
  question text,
  status text not null default 'model',
  model text,
  prompt_version text,
  answer jsonb not null,
  labels text[] not null default '{}',
  evidence_refs jsonb not null default '[]'::jsonb,
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now()
);

create index if not exists ai_reasoning_sessions_finding_idx
  on public.ai_reasoning_sessions (finding_id, created_at desc);
create index if not exists ai_reasoning_sessions_project_idx
  on public.ai_reasoning_sessions (project_id, created_at desc);

drop trigger if exists autofix_proposals_touch on public.autofix_proposals;
create trigger autofix_proposals_touch before update on public.autofix_proposals
  for each row execute function public.touch_updated_at();

alter table public.autofix_proposals enable row level security;
alter table public.autofix_patches enable row level security;
alter table public.autofix_validations enable row level security;
alter table public.autofix_pull_requests enable row level security;
alter table public.ai_reasoning_sessions enable row level security;

drop policy if exists autofix_proposals_select on public.autofix_proposals;
create policy autofix_proposals_select on public.autofix_proposals
  for select to authenticated using (public.is_workspace_member(workspace_id));

drop policy if exists autofix_patches_select on public.autofix_patches;
create policy autofix_patches_select on public.autofix_patches
  for select to authenticated using (
    exists (
      select 1 from public.autofix_proposals p
      where p.id = proposal_id and public.is_workspace_member(p.workspace_id)
    )
  );

drop policy if exists autofix_validations_select on public.autofix_validations;
create policy autofix_validations_select on public.autofix_validations
  for select to authenticated using (
    exists (
      select 1 from public.autofix_proposals p
      where p.id = proposal_id and public.is_workspace_member(p.workspace_id)
    )
  );

drop policy if exists autofix_pull_requests_select on public.autofix_pull_requests;
create policy autofix_pull_requests_select on public.autofix_pull_requests
  for select to authenticated using (public.is_workspace_member(workspace_id));

drop policy if exists ai_reasoning_sessions_select on public.ai_reasoning_sessions;
create policy ai_reasoning_sessions_select on public.ai_reasoning_sessions
  for select to authenticated using (public.is_workspace_member(workspace_id));

grant select on public.autofix_proposals to authenticated;
grant select on public.autofix_patches to authenticated;
grant select on public.autofix_validations to authenticated;
grant select on public.autofix_pull_requests to authenticated;
grant select on public.ai_reasoning_sessions to authenticated;

-- Rollback:
--   drop table if exists public.ai_reasoning_sessions;
--   drop table if exists public.autofix_pull_requests;
--   drop table if exists public.autofix_validations;
--   drop table if exists public.autofix_patches;
--   drop table if exists public.autofix_proposals;
