-- VibeCheck Agency Edition, Milestone 1: clients as sub-tenants of an agency
-- workspace, client membership, client-aware RLS and cross-tenant guards.
--
-- Design (approved):
--   * An agency is an existing workspaces row with kind = 'agency'. No new
--     tenant boundary is introduced.
--   * A client belongs to exactly one agency workspace (clients.workspace_id).
--   * Client portal users are recorded ONLY in client_members, never in
--     workspace_members. A trigger enforces that separation, so a client
--     administrator can never inherit agency-wide access (and an agency staff
--     member cannot silently become a client contact).
--   * projects.client_id is nullable: existing agency-wide and personal
--     projects keep working unchanged. A project with a client must belong to
--     the same workspace as that client, enforced by a composite foreign key,
--     so a cross-agency (workspace_id, client_id) pair is rejected by the
--     database itself.
--   * RLS predicates for existing tables are replaced with supersets: agency
--     workspace members keep exactly the access they had; the new path only
--     adds a client member's access to that client's own rows.
--   * Client portal roles never receive raw scanner output: finding_evidence,
--     scan_jobs, tool_executions, project_sources and scans keep their existing
--     workspace-member-only policies.
--   * Every clients / client_members mutation writes an audit_events row.
--
-- Additive only. No column becomes NOT NULL, nothing is dropped, and no
-- existing policy is removed without an equivalent-or-stronger replacement.
-- Minimum PostgreSQL version: 15 (ON DELETE SET NULL (column_list)).
--
-- Rollback: see the commented block at the end of this file.

/* ------------------------------------------------------------------ clients */

create table if not exists public.clients (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces (id) on delete cascade,
  name text not null check (char_length(name) between 2 and 120),
  slug text not null check (slug ~ '^[a-z0-9-]{2,48}$'),
  description text,
  status text not null default 'active' check (status in ('active', 'archived')),
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  -- Referenced by the composite foreign keys below; this is what makes a
  -- mismatched (client_id, workspace_id) pair impossible.
  constraint clients_id_workspace_key unique (id, workspace_id),
  constraint clients_workspace_slug_key unique (workspace_id, slug)
);

create index if not exists clients_workspace_idx
  on public.clients (workspace_id, created_at desc);

/* ---------------------------------------------------------- client membership */

create table if not exists public.client_members (
  id uuid primary key default gen_random_uuid(),
  client_id uuid not null,
  workspace_id uuid not null,
  user_id uuid not null references auth.users (id) on delete cascade,
  email text,
  role text not null default 'client_viewer'
    check (role in ('client_admin', 'client_viewer')),
  -- Revocation is a status change, not a delete, so the audit trail and the
  -- historical owner of a client-side comment survive.
  status text not null default 'active' check (status in ('active', 'revoked')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (client_id, user_id),
  constraint client_members_client_fk
    foreign key (client_id, workspace_id)
    references public.clients (id, workspace_id) on delete cascade
);

create index if not exists client_members_client_idx
  on public.client_members (client_id, role);
create index if not exists client_members_user_idx
  on public.client_members (user_id);

drop trigger if exists clients_touch on public.clients;
create trigger clients_touch before update on public.clients
  for each row execute function public.touch_updated_at();

drop trigger if exists client_members_touch on public.client_members;
create trigger client_members_touch before update on public.client_members
  for each row execute function public.touch_updated_at();

/* --------------------------------------------- project -> client ownership */

alter table public.projects add column if not exists client_id uuid;

alter table public.projects drop constraint if exists projects_client_fk;
alter table public.projects add constraint projects_client_fk
  foreign key (client_id, workspace_id)
  references public.clients (id, workspace_id) on delete restrict;

create index if not exists projects_client_idx
  on public.projects (client_id, created_at desc);

/* ----------------------------------------------------- audit event scoping */

alter table public.audit_events add column if not exists client_id uuid;

alter table public.audit_events drop constraint if exists audit_events_client_fk;
alter table public.audit_events add constraint audit_events_client_fk
  foreign key (client_id, workspace_id)
  references public.clients (id, workspace_id) on delete set null (client_id);

alter table public.audit_events drop constraint if exists audit_events_client_workspace_check;
alter table public.audit_events add constraint audit_events_client_workspace_check
  check (client_id is null or workspace_id is not null);

create index if not exists audit_events_client_idx
  on public.audit_events (client_id, created_at desc);

/* ------------------------------------------------------------------ helpers */

create or replace function public.client_workspace(c uuid)
returns uuid
language sql
stable
security definer
set search_path = public
as $$
  select workspace_id from public.clients where id = c;
$$;

-- Active membership only: a revoked row grants nothing, immediately.
create or replace function public.is_client_member(c uuid)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.client_members m
    where m.client_id = c
      and m.user_id = auth.uid()
      and m.status = 'active'
  );
$$;

create or replace function public.client_role(c uuid)
returns text
language sql
stable
security definer
set search_path = public
as $$
  select m.role
  from public.client_members m
  where m.client_id = c
    and m.user_id = auth.uid()
    and m.status = 'active'
  limit 1;
$$;

create or replace function public.has_client_role(c uuid, allowed text[])
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select coalesce(public.client_role(c) = any(allowed), false);
$$;

-- The client a project belongs to, or null for an agency-wide / personal
-- project. SECURITY DEFINER so a policy on findings/reports does not depend on
-- the caller's own projects policy.
create or replace function public.project_client_id(p uuid)
returns uuid
language sql
stable
security definer
set search_path = public
as $$
  select client_id from public.projects where id = p;
$$;

/* --------------------------------------------------------- integrity guards */

-- Client portal membership and agency staff membership are different planes.
-- Reject a client membership for someone who is already a member of the
-- agency workspace, so a client administrator can never hold workspace-wide
-- access through this table.
create or replace function public.guard_client_member_scope()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if exists (
    select 1
    from public.workspace_members wm
    where wm.workspace_id = new.workspace_id
      and wm.user_id = new.user_id
  ) then
    raise exception
      'agency staff cannot hold a client membership in the same workspace'
      using errcode = '23514';
  end if;
  return new;
end;
$$;

drop trigger if exists client_members_scope_guard on public.client_members;
create trigger client_members_scope_guard
  before insert or update on public.client_members
  for each row execute function public.guard_client_member_scope();

-- A client cannot be moved to another agency workspace: that would silently
-- re-home its projects, findings and reports across tenants.
create or replace function public.guard_client_workspace_immutable()
returns trigger
language plpgsql
as $$
begin
  if new.workspace_id <> old.workspace_id then
    raise exception 'a client cannot be moved between workspaces'
      using errcode = '23514';
  end if;
  return new;
end;
$$;

drop trigger if exists clients_workspace_immutable on public.clients;
create trigger clients_workspace_immutable
  before update on public.clients
  for each row execute function public.guard_client_workspace_immutable();

-- The pre-existing scan/finding/report chain only carried project_id and
-- workspace_id with independent foreign keys, so a row could claim workspace A
-- while pointing at a project in workspace B. Refuse that at the database.
create or replace function public.guard_project_workspace()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_workspace uuid;
begin
  if new.project_id is null then
    return new;
  end if;

  select p.workspace_id into v_workspace
  from public.projects p
  where p.id = new.project_id;

  if v_workspace is null then
    raise exception 'project % does not exist', new.project_id
      using errcode = '23503';
  end if;

  if v_workspace <> new.workspace_id then
    raise exception 'project % belongs to workspace %, not %',
      new.project_id, v_workspace, new.workspace_id
      using errcode = '23514';
  end if;

  return new;
end;
$$;

drop trigger if exists project_sources_project_workspace_guard on public.project_sources;
create trigger project_sources_project_workspace_guard
  before insert or update of project_id, workspace_id on public.project_sources
  for each row execute function public.guard_project_workspace();

drop trigger if exists scans_project_workspace_guard on public.scans;
create trigger scans_project_workspace_guard
  before insert or update of project_id, workspace_id on public.scans
  for each row execute function public.guard_project_workspace();

drop trigger if exists findings_project_workspace_guard on public.findings;
create trigger findings_project_workspace_guard
  before insert or update of project_id, workspace_id on public.findings
  for each row execute function public.guard_project_workspace();

drop trigger if exists reports_project_workspace_guard on public.reports;
create trigger reports_project_workspace_guard
  before insert or update of project_id, workspace_id on public.reports
  for each row execute function public.guard_project_workspace();

-- A project cannot be re-homed to another workspace at all.
create or replace function public.guard_project_workspace_immutable()
returns trigger
language plpgsql
as $$
begin
  if new.workspace_id <> old.workspace_id then
    raise exception 'a project cannot be moved between workspaces'
      using errcode = '23514';
  end if;
  return new;
end;
$$;

drop trigger if exists projects_workspace_immutable on public.projects;
create trigger projects_workspace_immutable
  before update on public.projects
  for each row execute function public.guard_project_workspace_immutable();

/* ------------------------------------------------------------ audit triggers */

create or replace function public.audit_client_change()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_action text;
  v_meta jsonb;
  v_workspace uuid;
  v_client uuid;
begin
  if tg_table_name = 'clients' then
    if tg_op = 'DELETE' then
      v_workspace := old.workspace_id;
      v_client := old.id;
      v_action := 'client.deleted';
      v_meta := jsonb_build_object(
        'name', old.name, 'slug', old.slug, 'status', old.status
      );
    else
      v_workspace := new.workspace_id;
      v_client := new.id;
      v_action := case tg_op
        when 'INSERT' then 'client.created'
        else 'client.updated'
      end;
      v_meta := jsonb_build_object(
        'name', new.name, 'slug', new.slug, 'status', new.status
      );
      if tg_op = 'UPDATE' then
        v_meta := v_meta || jsonb_build_object(
          'previous_name', old.name,
          'previous_status', old.status
        );
      end if;
    end if;
  elsif tg_table_name = 'client_members' then
    if tg_op = 'DELETE' then
      v_workspace := old.workspace_id;
      v_client := old.client_id;
      v_action := 'client_member.revoked';
      v_meta := jsonb_build_object(
        'role', old.role, 'status', old.status, 'email', old.email
      );
    else
      v_workspace := new.workspace_id;
      v_client := new.client_id;
      v_action := case
        when tg_op = 'INSERT' then 'client_member.granted'
        when new.status = 'revoked'
             and old.status is distinct from 'revoked' then 'client_member.revoked'
        else 'client_member.updated'
      end;
      v_meta := jsonb_build_object(
        'role', new.role, 'status', new.status, 'email', new.email
      );
      if tg_op = 'UPDATE' then
        v_meta := v_meta || jsonb_build_object(
          'previous_role', old.role,
          'previous_status', old.status
        );
      end if;
    end if;
  else
    if tg_op = 'DELETE' then
      return old;
    end if;
    return new;
  end if;

  insert into public.audit_events
    (workspace_id, client_id, actor_id, action, entity_type, entity_id, metadata)
  values
    (v_workspace, v_client, auth.uid(), v_action, tg_table_name,
     v_client::text, v_meta);

  if tg_op = 'DELETE' then
    return old;
  end if;
  return new;
end;
$$;

-- INSERT/UPDATE run AFTER the row exists (the audit row's composite foreign
-- key needs it); DELETE runs BEFORE, because the client is gone afterwards.
-- audit_events.client_id is then nulled by ON DELETE SET NULL (client_id) while
-- entity_id keeps the deleted client's id for the trail.
drop trigger if exists clients_audit on public.clients;
create trigger clients_audit
  after insert or update on public.clients
  for each row execute function public.audit_client_change();

drop trigger if exists clients_audit_delete on public.clients;
create trigger clients_audit_delete
  before delete on public.clients
  for each row execute function public.audit_client_change();

drop trigger if exists client_members_audit on public.client_members;
create trigger client_members_audit
  after insert or update or delete on public.client_members
  for each row execute function public.audit_client_change();

/* --------------------------------------------------------------------- RLS */

alter table public.clients enable row level security;
alter table public.client_members enable row level security;

-- Agency staff read every client in their workspace; a client portal user
-- reads only the client they are an active member of.
drop policy if exists clients_select on public.clients;
create policy clients_select on public.clients
  for select to authenticated
  using (
    public.is_workspace_member(workspace_id)
    or public.is_client_member(id)
  );

drop policy if exists clients_insert on public.clients;
create policy clients_insert on public.clients
  for insert to authenticated
  with check (
    public.has_workspace_role(workspace_id, array['owner', 'admin'])
    and (created_by is null or created_by = auth.uid())
  );

drop policy if exists clients_update on public.clients;
create policy clients_update on public.clients
  for update to authenticated
  using (public.has_workspace_role(workspace_id, array['owner', 'admin']))
  with check (public.has_workspace_role(workspace_id, array['owner', 'admin']));

drop policy if exists clients_delete on public.clients;
create policy clients_delete on public.clients
  for delete to authenticated
  using (public.has_workspace_role(workspace_id, array['owner', 'admin']));

-- Agency owner/admin manage the whole roster. A client administrator may only
-- add, edit or remove client_viewer rows inside the client they administer; it
-- can never grant client_admin or touch another client.
drop policy if exists client_members_select on public.client_members;
create policy client_members_select on public.client_members
  for select to authenticated
  using (
    public.has_workspace_role(workspace_id, array['owner', 'admin'])
    or public.is_client_member(client_id)
  );

drop policy if exists client_members_insert on public.client_members;
create policy client_members_insert on public.client_members
  for insert to authenticated
  with check (
    public.has_workspace_role(workspace_id, array['owner', 'admin'])
    or (
      public.has_client_role(client_id, array['client_admin'])
      and role = 'client_viewer'
      and status = 'active'
    )
  );

drop policy if exists client_members_update on public.client_members;
create policy client_members_update on public.client_members
  for update to authenticated
  using (
    public.has_workspace_role(workspace_id, array['owner', 'admin'])
    or (
      public.has_client_role(client_id, array['client_admin'])
      and role = 'client_viewer'
    )
  )
  with check (
    public.has_workspace_role(workspace_id, array['owner', 'admin'])
    or (
      public.has_client_role(client_id, array['client_admin'])
      and role = 'client_viewer'
    )
  );

drop policy if exists client_members_delete on public.client_members;
create policy client_members_delete on public.client_members
  for delete to authenticated
  using (
    public.has_workspace_role(workspace_id, array['owner', 'admin'])
    or (
      public.has_client_role(client_id, array['client_admin'])
      and role = 'client_viewer'
    )
  );

/* ---- replace three existing read policies with equivalent-or-stronger ones */

-- projects: unchanged for workspace members; a client member additionally sees
-- only projects explicitly assigned to their client (not agency-wide projects).
drop policy if exists projects_select on public.projects;
create policy projects_select on public.projects
  for select to authenticated
  using (
    public.is_workspace_member(workspace_id)
    or (client_id is not null and public.is_client_member(client_id))
  );

-- findings: same as before for workspace members. Client portal users read the
-- finding row (which carries the already-redacted `redacted_evidence`) but no
-- finding_evidence, scan_jobs, tool_executions or project_sources rows, because
-- those policies are untouched and require workspace membership.
drop policy if exists findings_select on public.findings;
create policy findings_select on public.findings
  for select to authenticated
  using (
    public.is_workspace_member(workspace_id)
    or public.is_client_member(public.project_client_id(project_id))
  );

-- reports: only the client-facing, finished report is visible to a client
-- portal role. Technical reports and drafts stay agency-only.
drop policy if exists reports_select on public.reports;
create policy reports_select on public.reports
  for select to authenticated
  using (
    public.is_workspace_member(workspace_id)
    or (
      report_type = 'client'
      and status = 'ready'
      and public.is_client_member(public.project_client_id(project_id))
    )
  );

-- audit: agency owner/admin keep the whole workspace trail. A client
-- administrator additionally sees only events that name their own client.
drop policy if exists audit_events_select on public.audit_events;
create policy audit_events_select on public.audit_events
  for select to authenticated
  using (
    public.has_workspace_role(workspace_id, array['owner', 'admin'])
    or (
      client_id is not null
      and public.has_client_role(client_id, array['client_admin'])
    )
  );

/* ------------------------------------------------------------------- grants */

grant select on public.projects to authenticated;
grant select on public.findings to authenticated;
grant select on public.reports to authenticated;
grant select on public.audit_events to authenticated;

grant select, insert, update, delete on public.clients to authenticated;
grant select, insert, update, delete on public.client_members to authenticated;
grant all on public.clients to service_role;
grant all on public.client_members to service_role;

revoke all on public.clients from anon;
revoke all on public.client_members from anon;

-- These SECURITY DEFINER helpers are only used by policies for signed-in
-- callers. Removing the default PUBLIC/anon grant stops an anonymous caller
-- from using them to probe whether a guessed project/client id exists.
revoke all on function public.client_workspace(uuid) from public, anon;
revoke all on function public.is_client_member(uuid) from public, anon;
revoke all on function public.client_role(uuid) from public, anon;
revoke all on function public.has_client_role(uuid, text[]) from public, anon;
revoke all on function public.project_client_id(uuid) from public, anon;

grant execute on function public.client_workspace(uuid) to authenticated, service_role;
grant execute on function public.is_client_member(uuid) to authenticated, service_role;
grant execute on function public.client_role(uuid) to authenticated, service_role;
grant execute on function public.has_client_role(uuid, text[]) to authenticated, service_role;
grant execute on function public.project_client_id(uuid) to authenticated, service_role;

notify pgrst, 'reload schema';

/* --------------------------------------------------------------- rollback */

-- Everything below is additive, so the rollback is symmetrical:
--
--   drop trigger if exists client_members_audit on public.client_members;
--   drop trigger if exists clients_audit on public.clients;
--   drop function if exists public.audit_client_change();
--   drop trigger if exists projects_workspace_immutable on public.projects;
--   drop function if exists public.guard_project_workspace_immutable();
--   drop trigger if exists reports_project_workspace_guard on public.reports;
--   drop trigger if exists findings_project_workspace_guard on public.findings;
--   drop trigger if exists scans_project_workspace_guard on public.scans;
--   drop trigger if exists project_sources_project_workspace_guard on public.project_sources;
--   drop function if exists public.guard_project_workspace();
--   drop trigger if exists clients_workspace_immutable on public.clients;
--   drop function if exists public.guard_client_workspace_immutable();
--   drop trigger if exists client_members_scope_guard on public.client_members;
--   drop function if exists public.guard_client_member_scope();
--   drop function if exists public.project_client_id(uuid);
--   drop function if exists public.has_client_role(uuid, text[]);
--   drop function if exists public.client_role(uuid);
--   drop function if exists public.is_client_member(uuid);
--   drop function if exists public.client_workspace(uuid);
--   -- restore the three original read policies from 20261109000001_core.sql:
--   drop policy if exists projects_select on public.projects;
--   create policy projects_select on public.projects for select to authenticated
--     using (public.is_workspace_member(workspace_id));
--   drop policy if exists findings_select on public.findings;
--   create policy findings_select on public.findings for select to authenticated
--     using (public.is_workspace_member(workspace_id));
--   drop policy if exists reports_select on public.reports;
--   create policy reports_select on public.reports for select to authenticated
--     using (public.is_workspace_member(workspace_id));
--   drop policy if exists audit_events_select on public.audit_events;
--   create policy audit_events_select on public.audit_events for select to authenticated
--     using (public.has_workspace_role(workspace_id, array['owner', 'admin']));
--   alter table public.audit_events drop constraint if exists audit_events_client_fk;
--   alter table public.audit_events drop constraint if exists audit_events_client_workspace_check;
--   alter table public.audit_events drop column if exists client_id;
--   alter table public.projects drop constraint if exists projects_client_fk;
--   alter table public.projects drop column if exists client_id;
--   drop table if exists public.client_members;   -- loses portal memberships
--   drop table if exists public.clients;          -- loses client records
--
-- Rollback limitations: dropping clients/client_members is destructive and
-- discards client portal memberships; archive a client (status = 'archived')
-- instead when the record must be kept. No existing workspace, project,
-- finding, report or quota row is modified by this migration, so rolling back
-- does not touch them.
