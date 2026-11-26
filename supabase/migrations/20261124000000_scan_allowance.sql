-- Free scan allowance (3 scans per user, restored 12 hours after exhaustion).
--
-- Rules enforced here, in the database, so no browser or API caller can bypass
-- them:
--   * the allowance is keyed by auth.users.id, never by workspace or project;
--   * one accepted assessment consumes exactly one scan;
--   * the count is mutated only inside consume_scan_quota(), which takes a row
--     lock, so concurrent requests cannot both take the last scan;
--   * a dedupe key makes a retried request idempotent;
--   * the 12 hour window is measured with the database clock (now()), never a
--     client timestamp;
--   * failures before acceptance refund the consumption.
--
-- Rollback: drop the functions and tables created at the end of this file.

/* ------------------------------------------------------------------ tables */

create table if not exists public.scan_quotas (
  user_id uuid primary key references auth.users (id) on delete cascade,
  used integer not null default 0
    check (used >= 0 and used <= 3),
  cycle_started_at timestamptz not null default now(),
  -- Set when the third scan of a cycle is accepted. The next allowance starts
  -- exactly 12 hours later.
  exhausted_at timestamptz,
  updated_at timestamptz not null default now()
);

comment on table public.scan_quotas is
  'One row per user: free scans consumed in the current allowance cycle.';

create table if not exists public.scan_quota_events (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  dedupe_key text not null,
  route text not null,
  workspace_id uuid references public.workspaces (id) on delete set null,
  scan_id uuid,
  consumed_at timestamptz not null default now(),
  unique (user_id, dedupe_key)
);

comment on table public.scan_quota_events is
  'Audit trail of consumed scans, one row per accepted assessment. The unique key makes retries idempotent.';

create index if not exists scan_quota_events_user_idx
  on public.scan_quota_events (user_id, consumed_at desc);

/* --------------------------------------------------------------------- RLS */

alter table public.scan_quotas enable row level security;
alter table public.scan_quota_events enable row level security;

-- A signed-in user may read their own allowance. There is deliberately no
-- insert/update/delete policy: the only writer is the SECURITY DEFINER function
-- below, so a client cannot grant itself scans.
drop policy if exists scan_quotas_select_own on public.scan_quotas;
create policy scan_quotas_select_own on public.scan_quotas
  for select using (auth.uid() = user_id);

drop policy if exists scan_quota_events_select_own on public.scan_quota_events;
create policy scan_quota_events_select_own on public.scan_quota_events
  for select using (auth.uid() = user_id);

/* --------------------------------------------------------------- functions */

-- Shape returned to callers. `reset_at` is when the next 3 scans unlock and is
-- null while the current allowance still has scans left.
create or replace function public.scan_allowance_state(
  p_used integer,
  p_exhausted_at timestamptz
)
returns jsonb
language sql
stable
as $$
  select jsonb_build_object(
    'limit', 3,
    'used', p_used,
    'remaining', greatest(3 - p_used, 0),
    'locked', p_used >= 3,
    'reset_at', case when p_used >= 3 then p_exhausted_at + interval '12 hours' end,
    'server_time', now()
  );
$$;

-- Current allowance. Read-only: it never rolls the cycle over, so a read at
-- 12:00:01 does not consume or mutate anything. consume_scan_quota() applies
-- the rollover even if the caller never reads first.
create or replace function public.scan_allowance(p_user uuid default null)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  target uuid := coalesce(p_user, auth.uid());
  row_used integer := 0;
  row_exhausted timestamptz;
begin
  if target is null then
    raise exception 'authentication required' using errcode = '42501';
  end if;
  -- A service-role caller (no auth.uid()) may name the user; a signed-in caller
  -- may only ask about themselves.
  if auth.uid() is not null and auth.uid() <> target then
    raise exception 'not allowed to read another user''s allowance'
      using errcode = '42501';
  end if;

  select used, exhausted_at into row_used, row_exhausted
    from public.scan_quotas where user_id = target;

  if not found then
    return public.scan_allowance_state(0, null);
  end if;

  -- A cycle whose window has elapsed is reported as reset, without writing.
  if row_used >= 3
     and (row_exhausted is null or now() >= row_exhausted + interval '12 hours') then
    return public.scan_allowance_state(0, null);
  end if;

  return public.scan_allowance_state(row_used, row_exhausted);
end;
$$;

-- Atomically take one scan from the caller's allowance.
--
-- Returns jsonb:
--   accepted   true when one scan was consumed
--   duplicate  true when p_dedupe_key was already used (nothing consumed)
--   locked     true when the allowance is exhausted and the window is running
--   reset_at   when the next allowance starts (only while locked)
create or replace function public.consume_scan_quota(
  p_user uuid default null,
  p_dedupe_key text default null,
  p_route text default 'scan',
  p_workspace_id uuid default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  target uuid := coalesce(p_user, auth.uid());
  key text := nullif(btrim(coalesce(p_dedupe_key, '')), '');
  row_used integer;
  row_exhausted timestamptz;
  available_at timestamptz;
begin
  if target is null then
    raise exception 'authentication required' using errcode = '42501';
  end if;
  if auth.uid() is not null and auth.uid() <> target then
    raise exception 'not allowed to consume another user''s allowance'
      using errcode = '42501';
  end if;

  -- Make sure the row exists, then lock it. Concurrent callers queue on this
  -- lock: the first commits its increment, the next re-reads the new value, so
  -- two requests can never both take the last scan.
  insert into public.scan_quotas (user_id) values (target)
    on conflict (user_id) do nothing;

  select used, exhausted_at into row_used, row_exhausted
    from public.scan_quotas where user_id = target
    for update;

  if key is not null then
    if exists (
      select 1 from public.scan_quota_events
      where user_id = target and dedupe_key = key
    ) then
      return jsonb_build_object(
        'accepted', false,
        'duplicate', true,
        'locked', row_used >= 3,
        'limit', 3,
        'used', row_used,
        'remaining', greatest(3 - row_used, 0),
        'reset_at', case
          when row_used >= 3 and row_exhausted is not null
          then row_exhausted + interval '12 hours'
        end,
        'server_time', now()
      );
    end if;
  end if;

  if row_used >= 3 then
    -- The window starts at the third accepted scan; if a row somehow lost the
    -- timestamp, start it now rather than unlocking immediately.
    if row_exhausted is null then
      update public.scan_quotas
        set exhausted_at = now(), updated_at = now()
        where user_id = target;
      row_exhausted := now();
    end if;

    available_at := row_exhausted + interval '12 hours';

    if now() >= available_at then
      update public.scan_quotas
        set used = 0,
            exhausted_at = null,
            cycle_started_at = now(),
            updated_at = now()
        where user_id = target;
      row_used := 0;
      row_exhausted := null;
    else
      return jsonb_build_object(
        'accepted', false,
        'duplicate', false,
        'locked', true,
        'limit', 3,
        'used', 3,
        'remaining', 0,
        'reset_at', available_at,
        'server_time', now()
      );
    end if;
  end if;

  update public.scan_quotas
    set used = row_used + 1,
        exhausted_at = case when row_used + 1 >= 3 then now() else null end,
        updated_at = now()
    where user_id = target;

  insert into public.scan_quota_events (user_id, dedupe_key, route, workspace_id)
  values (target, coalesce(key, gen_random_uuid()::text), p_route, p_workspace_id);

  return jsonb_build_object(
    'accepted', true,
    'duplicate', false,
    'locked', row_used + 1 >= 3,
    'limit', 3,
    'used', row_used + 1,
    'remaining', greatest(3 - (row_used + 1), 0),
    'reset_at', case
      when row_used + 1 >= 3 then now() + interval '12 hours'
    end,
    'server_time', now()
  );
end;
$$;

-- Give a scan back when the job was never accepted (validation error, storage
-- failure, backend 5xx). Idempotent: refunding an unknown key changes nothing.
create or replace function public.refund_scan_quota(
  p_user uuid default null,
  p_dedupe_key text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  target uuid := coalesce(p_user, auth.uid());
  key text := nullif(btrim(coalesce(p_dedupe_key, '')), '');
  row_used integer;
  row_exhausted timestamptz;
begin
  if target is null or key is null then
    raise exception 'user and dedupe key are required' using errcode = '22023';
  end if;
  if auth.uid() is not null and auth.uid() <> target then
    raise exception 'not allowed to refund another user''s allowance'
      using errcode = '42501';
  end if;

  delete from public.scan_quota_events
    where user_id = target and dedupe_key = key;

  if not found then
    return public.scan_allowance(target);
  end if;

  select used, exhausted_at into row_used, row_exhausted
    from public.scan_quotas where user_id = target
    for update;

  if row_used is null then
    return public.scan_allowance_state(0, null);
  end if;

  update public.scan_quotas
    set used = greatest(row_used - 1, 0),
        exhausted_at = case when row_used - 1 < 3 then null else exhausted_at end,
        updated_at = now()
    where user_id = target;

  return public.scan_allowance_state(greatest(row_used - 1, 0), null);
end;
$$;

/* ------------------------------------------------------------------ grants */

revoke all on function public.scan_allowance(uuid) from public;
revoke all on function public.consume_scan_quota(uuid, text, text, uuid) from public;
revoke all on function public.refund_scan_quota(uuid, text) from public;

grant execute on function public.scan_allowance(uuid) to authenticated, service_role;
grant execute on function public.consume_scan_quota(uuid, text, text, uuid)
  to authenticated, service_role;
grant execute on function public.refund_scan_quota(uuid, text) to authenticated, service_role;
