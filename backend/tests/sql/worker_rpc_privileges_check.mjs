/**
 * Regression test for worker queue RPC privileges.
 *
 * 20261203000000_restrict_worker_queue_rpcs.sql fixes a defect that cannot be
 * seen from application code: PostgreSQL grants EXECUTE on a new function to
 * PUBLIC by default, and revoking only anon/authenticated leaves anonymous
 * PostgREST callers with access. This test proves the pre-fix state (anon could
 * execute claim_scan_jobs), then proves the migration closes it for every queue
 * and recovery function, without touching the quota functions.
 *
 *   npm install --no-save @electric-sql/pglite
 *   node backend/tests/sql/worker_rpc_privileges_check.mjs
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { PGlite } from "@electric-sql/pglite";

const here = dirname(fileURLToPath(import.meta.url));
const migrationDir = join(here, "../../../supabase/migrations/");
const readMigration = (name) => readFileSync(join(migrationDir, name), "utf8");

const db = new PGlite();
let failures = 0;

function check(label, actual, expected) {
  const ok = JSON.stringify(actual) === JSON.stringify(expected);
  if (!ok) {
    failures += 1;
    console.error(
      `FAIL ${label}\n  expected ${JSON.stringify(expected)}\n  actual   ${JSON.stringify(actual)}`,
    );
  } else {
    console.log(`ok   ${label}`);
  }
}

await db.exec(`
  do $$ begin
    if not exists (select 1 from pg_roles where rolname = 'anon') then
      create role anon nologin;
    end if;
    if not exists (select 1 from pg_roles where rolname = 'authenticated') then
      create role authenticated nologin;
    end if;
    if not exists (select 1 from pg_roles where rolname = 'service_role') then
      create role service_role nologin bypassrls;
    end if;
  end $$;

  create schema if not exists auth;
  create table if not exists auth.users (id uuid primary key);
  create or replace function auth.uid() returns uuid
    language sql stable
    as $$ select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;

  set check_function_bodies = off;
`);

const core = readMigration("20261109000001_core.sql").replace(
  /create extension if not exists "pgcrypto";/i,
  "-- pgcrypto omitted: not available in PGlite; gen_random_uuid() is built in",
);
await db.exec(core);

for (const name of [
  "20261113000000_workspace_description.sql",
  "20261124000000_scan_allowance.sql",
  "20261127000000_scan_quota_daily_ist.sql",
  "20261201000000_scan_quota_restrict_anon.sql",
]) {
  await db.exec(readMigration(name));
}

// Stand-ins for the AI and recovery functions on a deployment that has not
// applied those later migrations. They have the real signatures so the
// migration's conditional branch is exercised.
await db.exec(`
  create or replace function public.claim_ai_jobs(p_worker text, p_limit integer default 2)
    returns integer language sql as $$ select 0 $$;
  create or replace function public.requeue_stale_ai_jobs(p_minutes integer default 10)
    returns integer language sql as $$ select 0 $$;
  create or replace function public.claim_ai_security_assessments(p_worker text, p_limit integer default 1)
    returns integer language sql as $$ select 0 $$;
  create or replace function public.requeue_stale_ai_security_assessments(p_minutes integer default 15)
    returns integer language sql as $$ select 0 $$;
  create or replace function public.fail_exhausted_scan_jobs(p_minutes integer default 15)
    returns integer language sql as $$ select 0 $$;
  create or replace function public.finalize_stale_scans(p_minutes integer default 15)
    returns integer language sql as $$ select 0 $$;
`);

const SIGNATURES = [
  "public.claim_scan_jobs(text, integer)",
  "public.requeue_stale_scan_jobs(integer)",
  "public.claim_ai_jobs(text, integer)",
  "public.requeue_stale_ai_jobs(integer)",
  "public.claim_ai_security_assessments(text, integer)",
  "public.requeue_stale_ai_security_assessments(integer)",
  "public.fail_exhausted_scan_jobs(integer)",
  "public.finalize_stale_scans(integer)",
];

async function privilege(role, signature) {
  const { rows } = await db.query(
    `select has_function_privilege($1, $2, 'execute') as allowed`,
    [role, signature],
  );
  return rows[0].allowed;
}

async function executeAs(role, sql) {
  await db.exec(`reset role; set role ${role};`);
  try {
    await db.query(sql);
    return "allowed";
  } catch (error) {
    return /permission denied/i.test(error.message) ? "denied" : error.message;
  } finally {
    await db.exec("reset role;");
  }
}

/* ------------------------------------------------- pre-fix state (evidence) */

check(
  "pre-fix: anonymous caller could execute claim_scan_jobs",
  await privilege("anon", "public.claim_scan_jobs(text, integer)"),
  true,
);
check(
  "pre-fix: anonymous caller could execute requeue_stale_scan_jobs",
  await privilege("anon", "public.requeue_stale_scan_jobs(integer)"),
  true,
);

/* --------------------------------------------------------------- the fix */

await db.exec(readMigration("20261203000000_restrict_worker_queue_rpcs.sql"));

for (const signature of SIGNATURES) {
  check(`${signature}: anon denied`, await privilege("anon", signature), false);
  check(
    `${signature}: authenticated denied`,
    await privilege("authenticated", signature),
    false,
  );
  check(
    `${signature}: service_role allowed`,
    await privilege("service_role", signature),
    true,
  );
}

check(
  "anonymous RPC call is refused by PostgreSQL",
  await executeAs("anon", "select public.claim_scan_jobs('attacker', 10)"),
  "denied",
);
check(
  "signed-in RPC call is refused by PostgreSQL",
  await executeAs(
    "authenticated",
    "select public.claim_scan_jobs('attacker', 10)",
  ),
  "denied",
);
check(
  "service_role can still claim jobs",
  await executeAs("service_role", "select public.claim_scan_jobs('worker', 10)"),
  "allowed",
);

/* ------------------------------------------------- quota functions untouched */

check(
  "authenticated can still read the allowance",
  await privilege("authenticated", "public.scan_allowance(uuid)"),
  true,
);
check(
  "authenticated can still consume a scan",
  await privilege(
    "authenticated",
    "public.consume_scan_quota(uuid, text, text, uuid)",
  ),
  true,
);
check(
  "anonymous still cannot execute consume_scan_quota",
  await privilege("anon", "public.consume_scan_quota(uuid, text, text, uuid)"),
  false,
);

/* --------------------------------------- ordinary workspace RPCs untouched */

check(
  "authenticated can still create a workspace",
  await privilege("authenticated", "public.create_workspace(text, text, text, text)"),
  true,
);

await db.close();

if (failures > 0) {
  console.error(`\n${failures} worker RPC privilege check(s) failed`);
  process.exit(1);
}
console.log("\nAll worker RPC privilege checks passed");
