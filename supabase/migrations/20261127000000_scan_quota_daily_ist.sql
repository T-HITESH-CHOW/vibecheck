-- Daily free scan allowance: 3 scans per account per calendar day in
-- Asia/Kolkata (IST), restored at 00:00 IST.
--
-- Replaces the 12-hour-after-exhaustion window from
-- 20261124000000_scan_allowance.sql. The rules that made that migration safe are
-- unchanged:
--   * the counter is keyed by auth.users.id, never by workspace or project;
--   * consume_scan_quota() takes a row lock, so concurrent requests cannot both
--     take the last scan of the day;
--   * the dedupe key makes a retried request idempotent;
--   * the day boundary is computed by PostgreSQL from now() and the named
--     timezone, never from a client timestamp or the server's local timezone;
--   * a failure before acceptance refunds the consumption.
--
-- Timezone note: IST is a fixed UTC+05:30 offset with no daylight saving, so a
-- midnight reset is always 18:30 UTC on the previous UTC date. The boundary is
-- expressed with `at time zone 'Asia/Kolkata'` rather than by adding a fixed
-- interval, so it stays correct if the database session timezone is changed.
--
-- Rollback (returns the deployment to the 12-hour window):
--   drop function if exists public.consume_scan_quota(uuid, text, text, uuid);
--   drop function if exists public.refund_scan_quota(uuid, text);
--   drop function if exists public.scan_allowance(uuid);
--   drop function if exists public.scan_allowance_state(integer, timestamptz);
--   drop function if exists public.scan_quota_reset_at(timestamptz);
--   drop function if exists public.scan_quota_ist_date(timestamptz);
--   alter table public.scan_quotas drop column if exists cycle_day;
--   -- then re-apply 20261124000000_scan_allowance.sql

/* --------------------------------------------------------------- day helpers */

-- The IST calendar date of a timestamp. Immutable so it can be used in a column
-- default and tested with fixed inputs.
create or replace function public.scan_quota_ist_date(p_at timestamptz)
returns date
language sql
immutable
as $$
  select (p_at at time zone 'Asia/Kolkata')::date;
$$;

-- The first instant of the next IST day, as an absolute timestamp. The next
-- allowance starts here, not "N hours after the third scan".
create or replace function public.scan_quota_reset_at(p_at timestamptz)
returns timestamptz
language sql
immutable
as $$
  select ((public.scan_quota_ist_date(p_at) + 1)::timestamp
    at time zone 'Asia/Kolkata');
$$;

/* ------------------------------------------------------------------- schema */

-- The day the row's `used` count belongs to. `exhausted_at` is retained only so
-- a rollback keeps its column; nothing reads or writes it any more.
alter table public.scan_quotas add column if not exists cycle_day date;

update public.scan_quotas
  set cycle_day = public.scan_quota_ist_date(now())
  where cycle_day is null;

alter table public.scan_quotas
  alter column cycle_day set default public.scan_quota_ist_date(now());

alter table public.scan_quotas
  alter column cycle_day set not null;

comment on column public.scan_quotas.cycle_day is
  'IST calendar date the used count belongs to; a different day means a fresh allowance.';
comment on column public.scan_quotas.exhausted_at is
  'Unused since the daily reset (kept for rollback compatibility).';
comment on table public.scan_quotas is
  'One row per user: free scans consumed on the current Asia/Kolkata calendar day.';

/* --------------------------------------------------------------- functions */

-- Shape returned to callers. `reset_at` is always the next IST midnight, so the
-- dashboard can show a countdown before the allowance is exhausted too.
--
-- Dropped rather than replaced: the second parameter is renamed, and PostgreSQL
-- will not rename an argument through CREATE OR REPLACE.
drop function if exists public.scan_allowance_state(integer, timestamptz);

create or replace function public.scan_allowance_state(
  p_used integer,
  p_reset_at timestamptz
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
    'reset_at', p_reset_at,
    'reset_timezone', 'Asia/Kolkata',
    'server_time', now()
  );
$$;

-- Current allowance. Read-only: a new day is reported as a fresh allowance
-- without writing, so rendering a dashboard cannot mutate the counter.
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
  row_day date;
  today date := public.scan_quota_ist_date(now());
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

  select used, cycle_day into row_used, row_day
    from public.scan_quotas where user_id = target;

  if not found or row_day is distinct from today then
    return public.scan_allowance_state(0, public.scan_quota_reset_at(now()));
  end if;

  return public.scan_allowance_state(
    least(row_used, 3), public.scan_quota_reset_at(now())
  );
end;
$$;

-- Atomically take one scan from the caller's allowance for today.
--
-- Returns jsonb:
--   accepted   true when one scan was consumed
--   duplicate  true when p_dedupe_key was already used (nothing consumed)
--   locked     true when today's three scans are used
--   reset_at   the next IST midnight, in both cases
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
  row_day date;
  today date := public.scan_quota_ist_date(now());
  next_reset timestamptz;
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
  -- two requests can never both take the last scan of the day.
  insert into public.scan_quotas (user_id, cycle_day)
    values (target, today)
    on conflict (user_id) do nothing;

  select used, cycle_day into row_used, row_day
    from public.scan_quotas where user_id = target
    for update;

  -- A new IST day is a fresh allowance, applied on the first request of the day
  -- whether that request is accepted or refused.
  if row_day is distinct from today then
    update public.scan_quotas
      set used = 0,
          cycle_day = today,
          exhausted_at = null,
          cycle_started_at = now(),
          updated_at = now()
      where user_id = target;
    row_used := 0;
  end if;

  next_reset := public.scan_quota_reset_at(now());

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
        'reset_at', next_reset,
        'reset_timezone', 'Asia/Kolkata',
        'server_time', now()
      );
    end if;
  end if;

  if row_used >= 3 then
    return jsonb_build_object(
      'accepted', false,
      'duplicate', false,
      'locked', true,
      'limit', 3,
      'used', 3,
      'remaining', 0,
      'reset_at', next_reset,
      'reset_timezone', 'Asia/Kolkata',
      'server_time', now()
    );
  end if;

  update public.scan_quotas
    set used = row_used + 1,
        cycle_day = today,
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
    'reset_at', next_reset,
    'reset_timezone', 'Asia/Kolkata',
    'server_time', now()
  );
end;
$$;

-- Give a scan back when the job was never accepted. Idempotent: refunding an
-- unknown key changes nothing.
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
  row_day date;
  today date := public.scan_quota_ist_date(now());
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

  select used, cycle_day into row_used, row_day
    from public.scan_quotas where user_id = target
    for update;

  if row_used is null or row_day is distinct from today then
    return public.scan_allowance_state(0, public.scan_quota_reset_at(now()));
  end if;

  update public.scan_quotas
    set used = greatest(row_used - 1, 0),
        updated_at = now()
    where user_id = target;

  return public.scan_allowance_state(
    greatest(row_used - 1, 0), public.scan_quota_reset_at(now())
  );
end;
$$;

/* ------------------------------------------------------------------ grants */

revoke all on function public.scan_quota_ist_date(timestamptz) from public;
revoke all on function public.scan_quota_reset_at(timestamptz) from public;
revoke all on function public.scan_allowance(uuid) from public;
revoke all on function public.consume_scan_quota(uuid, text, text, uuid) from public;
revoke all on function public.refund_scan_quota(uuid, text) from public;

grant execute on function public.scan_quota_ist_date(timestamptz) to authenticated, service_role;
grant execute on function public.scan_quota_reset_at(timestamptz) to authenticated, service_role;
grant execute on function public.scan_allowance(uuid) to authenticated, service_role;
grant execute on function public.consume_scan_quota(uuid, text, text, uuid)
  to authenticated, service_role;
grant execute on function public.refund_scan_quota(uuid, text) to authenticated, service_role;
