/**
 * Migration-level test for the worker recovery functions.
 *
 * Applies supabase/migrations/20261128000000_worker_recovery.sql to PGlite with
 * stub `scans` / `scan_jobs` tables, then checks the two behaviours the worker
 * relies on: exhausted jobs are failed, and scans whose jobs are all terminal are
 * closed with the right status. Nothing here waits for real time.
 *
 *   npm install --no-save @electric-sql/pglite
 *   node backend/tests/sql/recovery_check.mjs
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { PGlite } from "@electric-sql/pglite";

const here = dirname(fileURLToPath(import.meta.url));
const migration = readFileSync(
  join(here, "../../../supabase/migrations/20261128000000_worker_recovery.sql"),
  "utf8",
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

await db.exec(`
  do $$ begin
    if not exists (select 1 from pg_roles where rolname = 'anon') then
      create role anon;
    end if;
    if not exists (select 1 from pg_roles where rolname = 'authenticated') then
      create role authenticated;
    end if;
    if not exists (select 1 from pg_roles where rolname = 'service_role') then
      create role service_role;
    end if;
  end $$;

  create table public.scans (
    id uuid primary key,
    status text not null,
    started_at timestamptz,
    created_at timestamptz not null default now(),
    completed_at timestamptz,
    error_message text
  );

  create table public.scan_jobs (
    id uuid primary key default gen_random_uuid(),
    scan_id uuid not null,
    status text not null,
    attempts integer not null default 0,
    locked_at timestamptz,
    finished_at timestamptz,
    error_message text
  );
`);

await db.exec(migration);

const scan = (n) => `0000000${n}-0000-4000-8000-000000000000`;

// A running scan with an exhausted job, locked 20 minutes ago.
await db.exec(`
  insert into public.scans (id, status, started_at) values
    ('${scan(1)}', 'running', now() - interval '30 minutes'),
    ('${scan(2)}', 'running', now() - interval '30 minutes'),
    ('${scan(3)}', 'running', now() - interval '30 minutes'),
    ('${scan(4)}', 'running', now() - interval '30 minutes'),
    ('${scan(5)}', 'running', now() - interval '30 minutes'),
    ('${scan(6)}', 'completed', now() - interval '30 minutes');

  insert into public.scan_jobs (scan_id, status, attempts, locked_at) values
    ('${scan(1)}', 'running', 3, now() - interval '20 minutes'),
    ('${scan(1)}', 'completed', 1, now() - interval '25 minutes'),
    ('${scan(2)}', 'running', 1, now() - interval '1 minute'),
    ('${scan(3)}', 'completed', 1, now() - interval '25 minutes'),
    ('${scan(4)}', 'failed', 1, now() - interval '25 minutes'),
    ('${scan(5)}', 'queued', 0, null),
    ('${scan(6)}', 'completed', 1, now() - interval '40 minutes');
`);

const failCount = await db.query("select public.fail_exhausted_scan_jobs(15) as n");
check("one exhausted job failed", failCount.rows[0].n, 1);

const exhausted = await db.query(
  "select status, error_message from public.scan_jobs where scan_id = $1 and attempts = 3",
  [scan(1)],
);
check("exhausted job is failed", exhausted.rows[0].status, "failed");
check(
  "failed job says why",
  /after 3 attempts/.test(exhausted.rows[0].error_message),
  true,
);

const fresh = await db.query(
  "select status from public.scan_jobs where scan_id = $1",
  [scan(2)],
);
check("a recently locked job is left alone", fresh.rows[0].status, "running");

const finalCount = await db.query("select public.finalize_stale_scans(15) as n");
// scan 1 (one failed job), 3 (all completed), 4 (one failed job) are closeable;
// scan 2 has a running job; scan 5 has a queued job; scan 6 is already completed.
check("three scans closed", finalCount.rows[0].n, 3);

const statuses = await db.query("select id, status from public.scans order by id");
check("scan with a failed job is failed", statuses.rows[0].status, "failed");
check("scan with a running job stays running", statuses.rows[1].status, "running");
check("all-completed scan completes", statuses.rows[2].status, "completed");
check("scan with a failed job is failed (2)", statuses.rows[3].status, "failed");
check("scan with a queued job stays running", statuses.rows[4].status, "running");
check("a completed scan is untouched", statuses.rows[5].status, "completed");

// Scans with no jobs (URL assessments complete synchronously) are never touched.
await db.exec(
  `insert into public.scans (id, status, started_at) values ('${scan(7)}', 'running', now() - interval '2 hours')`,
);
await db.query("select public.finalize_stale_scans(15)");
const noJobs = await db.query("select status from public.scans where id = $1", [scan(7)]);
check("a scan with no jobs is left alone", noJobs.rows[0].status, "running");

await db.close();
if (failures > 0) {
  console.error(`\n${failures} recovery check(s) failed`);
  process.exit(1);
}
console.log("\nAll recovery checks passed");
