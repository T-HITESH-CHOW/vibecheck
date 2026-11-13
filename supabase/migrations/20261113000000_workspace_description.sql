-- Workspaces carry an optional description, and create_workspace() stores it as
-- part of the same transaction that creates the owner membership.
--
-- Applied to project wvdcndzdcrqussasscnx as tracked migration
-- "workspace_description" (idempotency key workspace-description-20261113).
-- The old 3-argument function is dropped first: create or replace with a new
-- signature would leave two overloads and make rpc('create_workspace') ambiguous.
-- p_kind and p_slug keep their defaults, so existing 3-argument callers still work.

alter table public.workspaces add column if not exists description text;

drop function if exists public.create_workspace(text, text, text);

create or replace function public.create_workspace(
  p_name text,
  p_kind text default 'personal',
  p_slug text default null,
  p_description text default null
)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  v_id uuid;
  v_slug text;
  v_email text;
begin
  if auth.uid() is null then
    raise exception 'authentication required';
  end if;

  v_slug := coalesce(nullif(p_slug, ''), lower(regexp_replace(p_name, '[^a-zA-Z0-9]+', '-', 'g')));
  v_slug := trim(both '-' from v_slug);
  if char_length(v_slug) < 2 then
    v_slug := 'workspace';
  end if;
  v_slug := left(v_slug, 40) || '-' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 6);

  v_email := nullif(current_setting('request.jwt.claims', true)::jsonb ->> 'email', '');

  insert into public.workspaces (name, slug, kind, created_by, description)
  values (trim(p_name), v_slug, coalesce(p_kind, 'personal'), auth.uid(),
          nullif(trim(coalesce(p_description, '')), ''))
  returning id into v_id;

  insert into public.workspace_members (workspace_id, user_id, email, role)
  values (v_id, auth.uid(), v_email, 'owner');

  insert into public.audit_events (workspace_id, actor_id, action, entity_type, entity_id)
  values (v_id, auth.uid(), 'workspace.created', 'workspace', v_id::text);

  return v_id;
end;
$$;

grant execute on function public.create_workspace(text, text, text, text) to authenticated;

-- Rollback:
--   drop function if exists public.create_workspace(text, text, text, text);
--   alter table public.workspaces drop column if exists description;
--   (restore the 3-argument definition from 20261109000001_core.sql)
