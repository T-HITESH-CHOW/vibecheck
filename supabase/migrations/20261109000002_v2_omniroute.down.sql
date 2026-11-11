-- Rollback for 20261109000002_v2_omniroute.sql.
-- Destructive: drops every V2 table. V1 tables are not touched.

drop table if exists public.framework_detections cascade;
drop table if exists public.github_change_events cascade;
drop table if exists public.security_receipts cascade;
drop table if exists public.contract_verification_results cascade;
drop table if exists public.contract_verification_runs cascade;
drop table if exists public.omniroute_executions cascade;
drop table if exists public.omniroute_plans cascade;
drop table if exists public.security_requirements cascade;
drop table if exists public.security_contract_versions cascade;
drop table if exists public.security_contracts cascade;

drop function if exists public.guard_approved_contract_version();
