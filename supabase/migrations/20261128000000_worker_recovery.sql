-- Worker crash recovery.
--
-- The queue already had requeue_stale_scan_jobs / requeue_stale_ai_jobs /
-- requeue_stale_ai_security_assessments, but nothing called them: a worker that
-- died mid-job left its rows in `running` forever and the scan stayed `running`
-- on the dashboard. This migration adds the two missing pieces — jobs that have
-- used all their attempts, and scans whose jobs can never finish again — so one
-- worker pass can settle them.
--
-- Rollback:
--   drop function if exists public.finalize_stale_scans(integer);
--   drop function if exists public.fail_exhausted_scan_jobs(integer);

-- A job that has already been claimed three times and is still `running` after
-- the stale window is not going to finish. Mark it failed rather than leaving it
-- invisible to claim_scan_jobs (which only selects attempts < 3).
create or replace function public.fail_exhausted_scan_jobs(p_minutes integer default 15)
returns integer
language plpgsql
security definer
set search_path = public
as $$
declare
  v_count integer;
begin
  update public.scan_jobs
  set status = 'failed',
      finished_at = now(),
      error_message = coalesce(
        error_message,
        format('Worker stopped responding after %s attempts.', attempts)
      )
  where status = 'running'
    and locked_at < now() - make_interval(mins => greatest(p_minutes, 1))
    and attempts >= 3;

  get diagnostics v_count = row_count;
  return v_count;
end;
$$;

-- A scan is only `queued`/`running` while at least one of its jobs is too. When
-- every job is terminal, the scan's final status follows from them: any failure
-- or cancellation makes the scan failed, otherwise it completed. Scans with no
-- jobs at all (a URL assessment, which completes synchronously) are untouched.
create or replace function public.finalize_stale_scans(p_minutes integer default 15)
returns integer
language plpgsql
security definer
set search_path = public
as $$
declare
  v_count integer;
begin
  update public.scans s
  set status = case
        when exists (
          select 1 from public.scan_jobs j
          where j.scan_id = s.id and j.status in ('failed', 'cancelled')
        ) then 'failed'
        else 'completed'
      end,
      completed_at = now(),
      error_message = case
        when exists (
          select 1 from public.scan_jobs j
          where j.scan_id = s.id and j.status in ('failed', 'cancelled')
        ) then coalesce(s.error_message, 'A scanner job did not finish; partial results are shown.')
        else s.error_message
      end
  where s.status in ('queued', 'running')
    and now() > coalesce(s.started_at, s.created_at)
      + make_interval(mins => greatest(p_minutes, 1))
    and exists (select 1 from public.scan_jobs j where j.scan_id = s.id)
    and not exists (
      select 1 from public.scan_jobs j
      where j.scan_id = s.id and j.status in ('queued', 'running')
    );

  get diagnostics v_count = row_count;
  return v_count;
end;
$$;

revoke all on function public.fail_exhausted_scan_jobs(integer) from public;
revoke all on function public.finalize_stale_scans(integer) from public;
revoke all on function public.fail_exhausted_scan_jobs(integer) from anon, authenticated;
revoke all on function public.finalize_stale_scans(integer) from anon, authenticated;
grant execute on function public.fail_exhausted_scan_jobs(integer) to service_role;
grant execute on function public.finalize_stale_scans(integer) to service_role;
