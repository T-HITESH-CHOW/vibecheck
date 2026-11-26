/**
 * Migration-level test for the free scan allowance.
 *
 * Runs the real SQL from supabase/migrations/20261124000000_scan_allowance.sql
 * against PGlite (PostgreSQL compiled to WASM), with a minimal auth shim. The
 * point is to exercise the deployed function bodies, not a Python mirror of
 * them.
 *
 * PGlite is a single-connection database, so true concurrent transactions are
 * not simulated here. Serialization relies on `select ... for update` in
 * consume_scan_quota; the sequential checks below verify the state machine it
 * guards.
 *
 * PGlite is not a project dependency; install it ad hoc before running:
 *
 *   npm install --no-save @electric-sql/pglite
 *   node backend/tests/sql/quota_check.mjs
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { PGlite } from "@electric-sql/pglite";

const here = dirname(fileURLToPath(import.meta.url));
const migration = readFileSync(
  join(here, "../../../supabase/migrations/20261124000000_scan_allowance.sql"),
  "utf8",
);

const db = new PGlite();
let failures = 0;

function check(label, actual, expected) {
  const ok = JSON.stringify(actual) === JSON.stringify(expected);
  if (!ok) {
    failures += 1;
    console.error(`FAIL ${label}\n  expected ${JSON.stringify(expected)}\n  actual   ${JSON.stringify(actual)}`);
  } else {
    console.log(`ok   ${label}`);
  }
}

async function asUser(userId) {
  await db.exec(`select set_config('request.jwt.claim.sub', '${userId}', false);`);
}

async function service() {
  await db.exec(`select set_config('request.jwt.claim.sub', '', false);`);
}

async function allowance() {
  const { rows } = await db.query("select public.scan_allowance() as state");
  return rows[0].state;
}

async function consume(key) {
  const { rows } = await db.query(
    "select public.consume_scan_quota(null, $1, 'test', null) as state",
    [key],
  );
  return rows[0].state;
}

const USER_A = "11111111-1111-4111-8111-111111111111";
const USER_B = "22222222-2222-4222-8222-222222222222";

await db.exec(`
  create schema if not exists auth;
  create table if not exists auth.users (id uuid primary key);
  create or replace function auth.uid() returns uuid
    language sql stable
    as $$ select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;
  -- Minimal stand-ins for objects the migration references.
  create table if not exists public.workspaces (id uuid primary key);
  do $$ begin
    if not exists (select 1 from pg_roles where rolname = 'authenticated') then
      create role authenticated;
    end if;
    if not exists (select 1 from pg_roles where rolname = 'service_role') then
      create role service_role;
    end if;
  end $$;
`);

await db.exec(migration);
await db.exec(`insert into auth.users (id) values ('${USER_A}'), ('${USER_B}');`);

await asUser(USER_A);
check("new account starts at 3", (await allowance()).remaining, 3);

const first = await consume("req-1");
check("first scan accepted", first.accepted, true);
check("first scan leaves 2", first.remaining, 2);
check("first scan not locked", first.locked, false);

const second = await consume("req-2");
check("second scan leaves 1", second.remaining, 1);

const third = await consume("req-3");
check("third scan leaves 0", third.remaining, 0);
check("third scan locks", third.locked, true);
check("third scan starts the window", typeof third.reset_at, "string");

const fourth = await consume("req-4");
check("fourth scan rejected", fourth.accepted, false);
check("fourth scan stays 0", fourth.remaining, 0);
check("fourth scan locked", fourth.locked, true);

check("allowance is 0 while locked", (await allowance()).remaining, 0);
check("allowance reports locked", (await allowance()).locked, true);

// Logging out and back in is a new session: the counter is bound to the user.
await service();
await asUser(USER_A);
check("sign out and in keeps 0", (await allowance()).remaining, 0);

// Another account has its own allowance.
await asUser(USER_B);
check("second user starts at 3", (await allowance()).remaining, 3);
const b1 = await consume("b-1");
check("second user scan leaves 2", b1.remaining, 2);
await asUser(USER_A);
check("first user is still at 0", (await allowance()).remaining, 0);

// A workspace or project change is a no-op for the counter: there is no such
// input. A duplicate request id must not consume twice.
const beforeDuplicate = await allowance();
const duplicate = await consume("req-3");
check("duplicate request is flagged", duplicate.duplicate, true);
check("duplicate request is not accepted", duplicate.accepted, false);
check(
  "duplicate request does not consume",
  (await allowance()).used,
  beforeDuplicate.used,
);

// A refund returns the scan (failed before the job was accepted).
await db.query("select public.refund_scan_quota(null, 'req-3')");
check("refund leaves 1", (await allowance()).remaining, 1);

// Nothing resets before the 12 hour window ends.
check("still locked before 12h", (await allowance()).remaining, 1);
const reConsume = await consume("req-5");
check("refunded scan can be taken again", reConsume.remaining, 0);

const early = await consume("req-6");
check("locked again before 12h", early.accepted, false);

// Move the database clock's reference: 12 hours after the third scan. This is
// the same row the function reads, so no wait is needed.
await db.query(
  "update public.scan_quotas set exhausted_at = now() - interval '12 hours 1 minute' where user_id = $1",
  [USER_A],
);
// The read-only view reports the elapsed cycle as available again (it does not
// mutate the row; consume applies the rollover).
check("allowance shows the restored window", (await allowance()).remaining, 3);
check("restored window is unlocked", (await allowance()).locked, false);

const afterWindow = await consume("req-7");
check("reset after 12h", afterWindow.accepted, true);
check("reset restores 3 then consumes 1", afterWindow.remaining, 2);
check("new cycle is unlocked", afterWindow.locked, false);

// The next cycle begins when this allowance is exhausted, not on a fixed
// schedule from the first cycle.
await consume("req-8");
const cycleEnd = await consume("req-9");
check("second cycle locks at its own third scan", cycleEnd.locked, true);
check("second cycle starts a new window", typeof cycleEnd.reset_at, "string");

// Failures before acceptance: refund is idempotent.
await asUser(USER_A);
await db.query("select public.refund_scan_quota($1, 'req-9')", [USER_A]);
await db.query("select public.refund_scan_quota($1, 'req-9')", [USER_A]);
check("second refund is a no-op", (await allowance()).remaining, 1);

// A signed-in user cannot read another account's allowance.
await asUser(USER_B);
let crossUser = "allowed";
try {
  await db.query("select public.scan_allowance($1)", [USER_A]);
} catch (error) {
  crossUser = error.message.includes("not allowed") ? "refused" : error.message;
}
check("cross-account read refused", crossUser, "refused");

await db.close();
if (failures > 0) {
  console.error(`\n${failures} quota check(s) failed`);
  process.exit(1);
}
console.log("\nAll quota checks passed");
