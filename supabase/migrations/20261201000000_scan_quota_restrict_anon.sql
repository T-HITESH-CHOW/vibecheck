-- Keep anonymous callers out of the scan allowance.
--
-- Supabase grants EXECUTE on every new function in `public` to anon,
-- authenticated and service_role by default. 20261124000000_scan_allowance.sql
-- revokes PUBLIC but not anon, so after that migration an anonymous PostgREST
-- caller still held EXECUTE. That matters because the functions treat a caller
-- with no `auth.uid()` as a trusted service-role caller that may name
-- `p_user` — which is how the backend spends and reads allowances. anon also
-- has no `auth.uid()`, so it could read, consume or refund any account's
-- allowance by passing that account's id.
--
-- anon has no legitimate use of these functions: the app always calls them with
-- the signed-in user's session (`authenticated`), and the backend uses the
-- service-role key (`service_role`). Only anon's grant is removed; the
-- authenticated and service_role grants, and the auth.uid() pinning inside each
-- function, are unchanged.
--
-- Rollback (re-opens the hole; only for parity with the previous migration):
--   grant execute on function public.scan_allowance(uuid) to anon;
--   grant execute on function public.consume_scan_quota(uuid, text, text, uuid) to anon;
--   grant execute on function public.refund_scan_quota(uuid, text) to anon;

revoke all on function public.scan_allowance(uuid) from anon;
revoke all on function public.consume_scan_quota(uuid, text, text, uuid) from anon;
revoke all on function public.refund_scan_quota(uuid, text) from anon;

-- Formatting/time helpers: no caller outside these functions needs them.
revoke all on function public.scan_allowance_state(integer, timestamptz) from anon, public;
revoke all on function public.scan_quota_ist_date(timestamptz) from anon;
revoke all on function public.scan_quota_reset_at(timestamptz) from anon;

-- PostgREST answers RPCs from a cached schema. Without this, an API process
-- that cached the schema before these functions existed keeps returning
-- PGRST202 ("could not find the function") until it reloads on its own.
notify pgrst, 'reload schema';
