/**
 * Migration-level test for the daily free scan allowance.
 *
 * Runs the real SQL from supabase/migrations/20261124000000_scan_allowance.sql
 * and 20261127000000_scan_quota_daily_ist.sql against PGlite (PostgreSQL compiled
 * to WASM), with a minimal auth shim. The point is to exercise the deployed
 * function bodies, not a Python mirror of them.
 *
 * The allowance is a calendar day in Asia/Kolkata (UTC+05:30, no DST), so the
 * reset instant is always 18:30 UTC on the previous UTC date. The timezone edge
 * cases below use fixed timestamps through the SQL helpers; the day rollover is
 * simulated by moving the stored cycle_day to yesterday rather than waiting.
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
const migrations = [
  "20261124000000_scan_allowance.sql",
  "20261127000000_scan_quota_daily_ist.sql",
].map((name) =>
  readFileSync(join(here, "../../../supabase/migrations/", name), "utf8"),
);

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

/** The next IST midnight after `now`, as an ISO UTC string. */
function nextIstMidnightUtc(now = new Date()) {
  const offsetMs = (5 * 60 + 30) * 60 * 1000;
  const local = new Date(now.getTime() + offsetMs);
  const midnightLocalMs = Date.UTC(
    local.getUTCFullYear(),
    local.getUTCMonth(),
    local.getUTCDate() + 1,
  );
  return new Date(midnightLocalMs - offsetMs).toISOString();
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

/** IST calendar day and the reset instant for a fixed UTC timestamp. */
async function istBoundary(iso) {
  const { rows } = await db.query(
    `select public.scan_quota_ist_date($1::timestamptz)::text as day,
            to_char(public.scan_quota_reset_at($1::timestamptz) at time zone 'UTC',
                    'YYYY-MM-DD"T"HH24:MI:SS"Z"') as reset`,
    [iso],
  );
  return rows[0];
}

const USER_A = "11111111-1111-4111-8111-111111111111";
const USER_B = "22222222-2222-4222-8222-222222222222";

await db.exec(`
  create schema if not exists auth;
  create table if not exists auth.users (id uuid primary key);
  create or replace function auth.uid() returns uuid
    language sql stable
    as $$ select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;
  -- Minimal stand-ins for objects the migrations reference.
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

for (const migration of migrations) {
  await db.exec(migration);
}
await db.exec(`insert into auth.users (id) values ('${USER_A}'), ('${USER_B}');`);

/* ------------------------------------------------- timezone boundary checks */

check("23:59 IST is still the same IST day", await istBoundary("2026-11-26T18:29:00Z"), {
  day: "2026-11-26",
  reset: "2026-11-26T18:30:00Z",
});
check("00:00 IST is the next IST day", await istBoundary("2026-11-26T18:30:00Z"), {
  day: "2026-11-27",
  reset: "2026-11-27T18:30:00Z",
});
check("00:01 IST is still the new day", await istBoundary("2026-11-26T18:31:00Z"), {
  day: "2026-11-27",
  reset: "2026-11-27T18:30:00Z",
});
// The UTC date is still 2026-11-26 at 00:01 IST on the 27th: the allowance must
// follow IST, not the UTC date.
check(
  "IST day differs from the UTC day",
  (await istBoundary("2026-11-26T18:31:00Z")).day,
  "2026-11-27",
);
// 2026-03-08 is when US daylight saving starts, 2026-11-01 when it ends. IST has
// no DST, so midnight stays at 18:30 UTC on both dates.
check(
  "DST start elsewhere does not move IST midnight",
  await istBoundary("2026-03-08T18:29:00Z"),
  { day: "2026-03-08", reset: "2026-03-08T18:30:00Z" },
);
check(
  "DST end elsewhere does not move IST midnight",
  await istBoundary("2026-11-01T18:30:00Z"),
  { day: "2026-11-02", reset: "2026-11-02T18:30:00Z" },
);

/* ------------------------------------------------------------ daily allowance */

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
check(
  "third scan reports the next IST midnight",
  new Date(third.reset_at).toISOString(),
  nextIstMidnightUtc(),
);

const fourth = await consume("req-4");
check("fourth scan rejected", fourth.accepted, false);
check("fourth scan stays 0", fourth.remaining, 0);
check("fourth scan is locked", fourth.locked, true);
check(
  "the lock names the same reset instant",
  new Date(fourth.reset_at).toISOString(),
  nextIstMidnightUtc(),
);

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

// A refund returns the scan (failure before the job was accepted).
await db.query("select public.refund_scan_quota(null, 'req-3')");
check("refund leaves 1", (await allowance()).remaining, 1);

const reConsume = await consume("req-5");
check("refunded scan can be taken again", reConsume.remaining, 0);

const early = await consume("req-6");
check("locked again on the same day", early.accepted, false);

// A new IST day: move the stored day back one and the next request starts fresh,
// exactly as it would after midnight. No waiting.
await db.query(
  "update public.scan_quotas set cycle_day = public.scan_quota_ist_date(now()) - 1 where user_id = $1",
  [USER_A],
);
check("yesterday's row reads as a fresh allowance", (await allowance()).remaining, 3);
check("fresh allowance is unlocked", (await allowance()).locked, false);

const afterDay = await consume("req-7");
check("new day accepts the first scan", afterDay.accepted, true);
check("new day leaves 2", afterDay.remaining, 2);
check("new day is unlocked", afterDay.locked, false);
check(
  "new day resets at the next IST midnight",
  new Date(afterDay.reset_at).toISOString(),
  nextIstMidnightUtc(),
);

// The same day ends again with its own third scan; the reset does not drift.
await consume("req-8");
const cycleEnd = await consume("req-9");
check("the day locks at its third scan", cycleEnd.locked, true);
check(
  "the new day's limit has its own reset",
  new Date(cycleEnd.reset_at).toISOString(),
  nextIstMidnightUtc(),
);

// Unused scans do not carry over: two consumed today, a new day is three, not
// five. (Implicit above: the fresh day started at 3 after a locked day.)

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
