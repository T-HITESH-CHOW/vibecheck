-- Worker queue RPCs: service role only.
--
-- Supabase grants EXECUTE on every new function in `public` to PUBLIC (and to
-- anon / authenticated / service_role). 20261109000001_core.sql revoked anon and
-- authenticated but not PUBLIC, so after that migration an anonymous PostgREST
-- caller still held EXECUTE on claim_scan_jobs() and requeue_stale_scan_jobs().
--
-- That is a live queue-integrity defect: an unauthenticated caller could claim
-- every queued job (setting it to `running` under a lock owner it chose, so the
-- real worker never picks it up), or requeue jobs that a healthy worker is
-- running until attempts are exhausted. It is not a data-read hole, but it is a
-- denial of service and it corrupts attempt accounting.
--
-- The same PUBLIC default applied to the AI queue functions and the recovery
-- helpers. All of them are worker-only: the backend calls them with the
-- service-role key. This migration removes the grant from PUBLIC, anon and
-- authenticated, and keeps it for service_role.
--
-- Conditional on signature: a deployment that has not applied the AI or worker
-- recovery migrations must still receive the scan-queue fix.
--
-- Rollback (re-opens the hole; only for parity with the previous state):
--   grant execute on function public.claim_scan_jobs(text, integer) to anon, authenticated;
--   grant execute on function public.requeue_stale_scan_jobs(integer) to anon, authenticated;
--   ... repeat for the other signatures listed below.

do $$
declare
  sig text;
  sigs text[] := array[
    'public.claim_scan_jobs(text, integer)',
    'public.requeue_stale_scan_jobs(integer)',
    'public.claim_ai_jobs(text, integer)',
    'public.requeue_stale_ai_jobs(integer)',
    'public.claim_ai_security_assessments(text, integer)',
    'public.requeue_stale_ai_security_assessments(integer)',
    'public.fail_exhausted_scan_jobs(integer)',
    'public.finalize_stale_scans(integer)'
  ];
begin
  foreach sig in array sigs loop
    if to_regprocedure(sig) is not null then
      execute format(
        'revoke all on function %s from public, anon, authenticated', sig
      );
      execute format('grant execute on function %s to service_role', sig);
    end if;
  end loop;
end;
$$;

notify pgrst, 'reload schema';
