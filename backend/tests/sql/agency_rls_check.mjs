/**
 * Migration-level test for the Agency Edition M1 schema and RLS.
 *
 * Applies the real SQL from supabase/migrations in order to PGlite
 * (PostgreSQL compiled to WASM), then switches the session between the
 * `authenticated` and `anon` roles exactly as PostgREST does, and asserts what
 * each tenant can see and write.
 *
 * Two runner settings mirror Supabase's migration runner: `pgcrypto` is not
 * bundled by PGlite (gen_random_uuid() is core since PostgreSQL 13), and
 * check_function_bodies is off because the core migration defines SQL helper
 * functions before the tables they read. Every table, policy, trigger and
 * helper under test is the deployed SQL.
 *
 * PGlite is a single-connection database, so this is not a concurrency test. It
 * is a tenant-isolation test: policies are evaluated by PostgreSQL itself for a
 * non-superuser role, which is what protects direct PostgREST access.
 *
 *   npm install --no-save @electric-sql/pglite
 *   node backend/tests/sql/agency_rls_check.mjs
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

/* ------------------------------------------------------------------ fixtures */

const W_A = "10000000-0000-4000-8000-00000000000a";
const W_B = "10000000-0000-4000-8000-00000000000b";

const C_A1 = "20000000-0000-4000-8000-0000000000a1";
const C_A2 = "20000000-0000-4000-8000-0000000000a2";
const C_B1 = "20000000-0000-4000-8000-0000000000b1";

const U_OWNER_A = "30000000-0000-4000-8000-0000000000a1";
const U_ANALYST_A = "30000000-0000-4000-8000-0000000000a2";
const U_OWNER_B = "30000000-0000-4000-8000-0000000000b1";
const U_CA_ADMIN = "40000000-0000-4000-8000-0000000000a1";
const U_CA_VIEWER = "40000000-0000-4000-8000-0000000000a2";
const U_CB_ADMIN = "40000000-0000-4000-8000-0000000000b1";
const U_NEW_CLIENT = "40000000-0000-4000-8000-0000000000c1";
const U_QUOTA = "50000000-0000-4000-8000-0000000000f1";

const P_A1 = "60000000-0000-4000-8000-0000000000a1";
const P_A2 = "60000000-0000-4000-8000-0000000000a2";
const P_AG = "60000000-0000-4000-8000-0000000000a3";
const P_B1 = "60000000-0000-4000-8000-0000000000b1";

const F_A1 = "70000000-0000-4000-8000-0000000000a1";
const F_AG = "70000000-0000-4000-8000-0000000000a2";
const F_B1 = "70000000-0000-4000-8000-0000000000b1";

const R_A1 = "80000000-0000-4000-8000-0000000000a1";
const R_A1_TECH = "80000000-0000-4000-8000-0000000000a2";
const R_A1_DRAFT = "80000000-0000-4000-8000-0000000000a3";
const R_B1 = "80000000-0000-4000-8000-0000000000b1";

const S_A1 = "90000000-0000-4000-8000-0000000000a1";
const S_B1 = "90000000-0000-4000-8000-0000000000b1";

const SRC_A1 = "a0000000-0000-4000-8000-0000000000a1";
const E_A1 = "b0000000-0000-4000-8000-0000000000a1";

/* --------------------------------------------------------------- bootstrap */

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
  create table if not exists auth.users (
    id uuid primary key,
    email text
  );
  create or replace function auth.uid() returns uuid
    language sql stable
    as $$ select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;

  set check_function_bodies = off;
`);

// Real migrations, in timestamp order. 20261113000000 (workspace description)
// is omitted: it only replaces create_workspace and is unrelated to tenants.
const core = readMigration("20261109000001_core.sql").replace(
  /create extension if not exists "pgcrypto";/i,
  "-- pgcrypto omitted: not available in PGlite; gen_random_uuid() is built in",
);
await db.exec(core);

for (const name of [
  "20261124000000_scan_allowance.sql",
  "20261127000000_scan_quota_daily_ist.sql",
  "20261201000000_scan_quota_restrict_anon.sql",
  "20261202000000_agency_clients.sql",
]) {
  await db.exec(readMigration(name));
}

await db.exec(`
  insert into auth.users (id, email) values
    ('${U_OWNER_A}', 'owner-a@agency.test'),
    ('${U_ANALYST_A}', 'analyst-a@agency.test'),
    ('${U_OWNER_B}', 'owner-b@agency.test'),
    ('${U_CA_ADMIN}', 'admin@client-a.test'),
    ('${U_CA_VIEWER}', 'viewer@client-a.test'),
    ('${U_CB_ADMIN}', 'admin@client-b.test'),
    ('${U_NEW_CLIENT}', 'new@client-a.test'),
    ('${U_QUOTA}', 'quota@agency.test');

  insert into public.workspaces (id, name, slug, kind, created_by) values
    ('${W_A}', 'Agency A', 'agency-a', 'agency', '${U_OWNER_A}'),
    ('${W_B}', 'Agency B', 'agency-b', 'agency', '${U_OWNER_B}');

  insert into public.workspace_members (workspace_id, user_id, email, role) values
    ('${W_A}', '${U_OWNER_A}', 'owner-a@agency.test', 'owner'),
    ('${W_A}', '${U_ANALYST_A}', 'analyst-a@agency.test', 'analyst'),
    ('${W_B}', '${U_OWNER_B}', 'owner-b@agency.test', 'owner');

  insert into public.clients (id, workspace_id, name, slug, created_by) values
    ('${C_A1}', '${W_A}', 'Client A1', 'client-a1', '${U_OWNER_A}'),
    ('${C_A2}', '${W_A}', 'Client A2', 'client-a2', '${U_OWNER_A}'),
    ('${C_B1}', '${W_B}', 'Client B1', 'client-b1', '${U_OWNER_B}');

  insert into public.client_members
    (client_id, workspace_id, user_id, email, role) values
    ('${C_A1}', '${W_A}', '${U_CA_ADMIN}', 'admin@client-a.test', 'client_admin'),
    ('${C_A1}', '${W_A}', '${U_CA_VIEWER}', 'viewer@client-a.test', 'client_viewer'),
    ('${C_B1}', '${W_B}', '${U_CB_ADMIN}', 'admin@client-b.test', 'client_admin');

  insert into public.projects
    (id, workspace_id, client_id, name, created_by) values
    ('${P_A1}', '${W_A}', '${C_A1}', 'Client A1 portal', '${U_OWNER_A}'),
    ('${P_A2}', '${W_A}', '${C_A2}', 'Client A2 portal', '${U_OWNER_A}'),
    ('${P_AG}', '${W_A}', null, 'Agency A internal', '${U_OWNER_A}'),
    ('${P_B1}', '${W_B}', '${C_B1}', 'Client B1 portal', '${U_OWNER_B}');

  insert into public.findings
    (id, workspace_id, project_id, severity, title, fingerprint, scanner) values
    ('${F_A1}', '${W_A}', '${P_A1}', 'high', 'Client A1 SQL injection', 'fp-a1', 'semgrep'),
    ('${F_AG}', '${W_A}', '${P_AG}', 'medium', 'Agency internal finding', 'fp-ag', 'semgrep'),
    ('${F_B1}', '${W_B}', '${P_B1}', 'critical', 'Client B1 leaked key', 'fp-b1', 'gitleaks');

  insert into public.finding_evidence
    (id, workspace_id, finding_id, kind, snippet) values
    ('${E_A1}', '${W_A}', '${F_A1}', 'scanner_output', 'raw scanner output A1');

  insert into public.reports
    (id, workspace_id, project_id, report_type, status, summary) values
    ('${R_A1}', '${W_A}', '${P_A1}', 'client', 'ready', 'Client report A1'),
    ('${R_A1_TECH}', '${W_A}', '${P_A1}', 'technical', 'ready', 'Technical report A1'),
    ('${R_A1_DRAFT}', '${W_A}', '${P_A1}', 'client', 'draft', 'Draft report A1'),
    ('${R_B1}', '${W_B}', '${P_B1}', 'client', 'ready', 'Client report B1');

  insert into public.scans (id, workspace_id, project_id, status) values
    ('${S_A1}', '${W_A}', '${P_A1}', 'completed'),
    ('${S_B1}', '${W_B}', '${P_B1}', 'completed');

  insert into public.project_sources
    (id, workspace_id, project_id, kind, storage_path) values
    ('${SRC_A1}', '${W_A}', '${P_A1}', 'zip', 'sources/a1.zip');
`);

// The seed ran as the owner and therefore produced audit rows; start the audit
// assertions from a known two-row state.
await db.exec(`
  delete from public.audit_events;
  insert into public.audit_events (workspace_id, client_id, action, entity_type, entity_id)
  values
    ('${W_A}', null, 'project.created', 'project', '${P_AG}'),
    ('${W_A}', '${C_A1}', 'client.updated', 'client', '${C_A1}'),
    ('${W_B}', null, 'project.created', 'project', '${P_B1}');
`);

/* ------------------------------------------------- role switching helpers */

async function asRole(userId, role) {
  await db.exec(
    `reset role;
     select set_config('request.jwt.claim.sub', '${userId ?? ""}', false);
     set role ${role};`,
  );
}

async function asSuperuser() {
  await db.exec(`reset role; select set_config('request.jwt.claim.sub', '', false);`);
}

async function query(sql, params = []) {
  return (await db.query(sql, params)).rows;
}

async function scalar(sql, params = []) {
  const rows = await query(sql, params);
  return Number(rows[0].c);
}

async function countAs(userId, sql, params = []) {
  await asRole(userId, "authenticated");
  try {
    return await scalar(sql, params);
  } finally {
    await asSuperuser();
  }
}

async function countWhere(userId, table, where = "true", params = []) {
  return countAs(userId, `select count(*)::int as c from public.${table} where ${where}`, params);
}

async function attemptSuperuser(sql, params = []) {
  await asSuperuser();
  try {
    const result = await db.query(sql, params);
    return { ok: true, rows: result.rows.length };
  } catch (error) {
    return { ok: false, error: error.message };
  }
}

async function attempt(userId, role, sql, params = []) {
  await asRole(userId, role);
  try {
    const result = await db.query(sql, params);
    return { ok: true, rows: result.rows.length, rowsData: result.rows };
  } catch (error) {
    return { ok: false, error: error.message };
  } finally {
    await asSuperuser();
  }
}

/* --------------------------------------------------------------- grants */

// What Supabase's default privileges give the API roles. RLS is what must stop
// a cross-tenant read or write; table privileges exist so a denial is an empty
// result or a policy error, not merely "permission denied for table".
await db.exec(`
  grant usage on schema public to anon, authenticated;
  grant usage on schema auth to anon, authenticated;
  grant execute on function auth.uid() to anon, authenticated;
  grant select, insert, update, delete on all tables in schema public to anon, authenticated;
  grant execute on all functions in schema public to authenticated;
`);

/* ===================================================== 1. agency isolation */

check(
  "agency owner sees only its own workspace's two clients",
  await countWhere(U_OWNER_A, "clients"),
  2,
);
check(
  "agency owner cannot read the other agency's client",
  await countWhere(U_OWNER_A, "clients", "id = $1", [C_B1]),
  0,
);
check(
  "agency analyst sees the agency's clients",
  await countWhere(U_ANALYST_A, "clients"),
  2,
);
check(
  "second agency owner sees only its own client",
  await countWhere(U_OWNER_B, "clients"),
  1,
);
check(
  "agency owner sees all own projects (incl. agency-wide)",
  await countWhere(U_OWNER_A, "projects"),
  3,
);
check(
  "agency owner cannot read the other agency's project",
  await countWhere(U_OWNER_A, "projects", "id = $1", [P_B1]),
  0,
);
check("agency owner sees own findings", await countWhere(U_OWNER_A, "findings"), 2);
check(
  "agency owner cannot read the other agency's finding",
  await countWhere(U_OWNER_A, "findings", "id = $1", [F_B1]),
  0,
);
check("agency owner sees own reports", await countWhere(U_OWNER_A, "reports"), 3);
check(
  "agency owner cannot read the other agency's report",
  await countWhere(U_OWNER_A, "reports", "id = $1", [R_B1]),
  0,
);
check("agency owner sees own audit trail", await countWhere(U_OWNER_A, "audit_events"), 2);
check(
  "other agency has no visibility of the first agency's audit trail",
  await countWhere(U_OWNER_B, "audit_events"),
  1,
);
check(
  "agency owner still sees the workspace roster",
  await countWhere(U_OWNER_A, "workspace_members"),
  2,
);

/* ============================================ 2. client portal read scoping */

check(
  "client viewer sees only its own client",
  await countWhere(U_CA_VIEWER, "clients"),
  1,
);
check(
  "client viewer cannot read the sibling client",
  await countWhere(U_CA_VIEWER, "clients", "id = $1", [C_A2]),
  0,
);
check(
  "client viewer cannot read the other agency's client",
  await countWhere(U_CA_VIEWER, "clients", "id = $1", [C_B1]),
  0,
);
check(
  "client viewer sees only its client's projects",
  await countWhere(U_CA_VIEWER, "projects"),
  1,
);
check(
  "client viewer cannot read an agency-wide project",
  await countWhere(U_CA_VIEWER, "projects", "id = $1", [P_AG]),
  0,
);
check(
  "client viewer cannot read the sibling client's project",
  await countWhere(U_CA_VIEWER, "projects", "id = $1", [P_A2]),
  0,
);
check(
  "client viewer sees only its client's findings",
  await countWhere(U_CA_VIEWER, "findings"),
  1,
);
check(
  "client viewer cannot read the other agency's finding",
  await countWhere(U_CA_VIEWER, "findings", "id = $1", [F_B1]),
  0,
);
check(
  "client viewer sees only the ready client-facing report",
  await countWhere(U_CA_VIEWER, "reports"),
  1,
);
check(
  "client viewer cannot read a technical report",
  await countWhere(U_CA_VIEWER, "reports", "id = $1", [R_A1_TECH]),
  0,
);
check(
  "client viewer cannot read a draft client report",
  await countWhere(U_CA_VIEWER, "reports", "id = $1", [R_A1_DRAFT]),
  0,
);
check(
  "client viewer sees its client's member roster",
  await countWhere(U_CA_VIEWER, "client_members"),
  2,
);

/* --------------------------------- no raw scanner / source-code exposure */

check(
  "client viewer sees no raw finding evidence",
  await countWhere(U_CA_VIEWER, "finding_evidence"),
  0,
);
check(
  "client viewer sees no source archives",
  await countWhere(U_CA_VIEWER, "project_sources"),
  0,
);
check(
  "client viewer sees no scan job output",
  await countWhere(U_CA_VIEWER, "scan_jobs"),
  0,
);
check(
  "client viewer sees no scan rows",
  await countWhere(U_CA_VIEWER, "scans"),
  0,
);
check(
  "client viewer sees no tool execution log",
  await countWhere(U_CA_VIEWER, "tool_executions"),
  0,
);
check(
  "client viewer sees no integration configuration",
  await countWhere(U_CA_VIEWER, "integration_configs"),
  0,
);

/* ============================================ 3. client viewer cannot write */

const viewerFindingUpdate = await attempt(
  U_CA_VIEWER,
  "authenticated",
  `update public.findings set title = 'viewer edit' where id = $1 returning id`,
  [F_A1],
);
check("client viewer cannot update a finding", viewerFindingUpdate.rows, 0);

const viewerFindingInsert = await attempt(
  U_CA_VIEWER,
  "authenticated",
  `insert into public.findings
     (workspace_id, project_id, title, fingerprint, scanner)
   values ($1, $2, 'injected', 'fp-inject', 'manual')`,
  [W_A, P_A1],
);
check("client viewer cannot insert a finding", viewerFindingInsert.ok, false);

const viewerProjectInsert = await attempt(
  U_CA_VIEWER,
  "authenticated",
  `insert into public.projects (workspace_id, client_id, name, created_by)
   values ($1, $2, 'viewer project', $3)`,
  [W_A, C_A1, U_CA_VIEWER],
);
check("client viewer cannot insert a project", viewerProjectInsert.ok, false);

const viewerReportDelete = await attempt(
  U_CA_VIEWER,
  "authenticated",
  `delete from public.reports where id = $1 returning id`,
  [R_A1],
);
check("client viewer cannot delete a report", viewerReportDelete.rows, 0);

const viewerMemberInsert = await attempt(
  U_CA_VIEWER,
  "authenticated",
  `insert into public.client_members (client_id, workspace_id, user_id, role)
   values ($1, $2, $3, 'client_viewer')`,
  [C_A1, W_A, U_NEW_CLIENT],
);
check("client viewer cannot add a client member", viewerMemberInsert.ok, false);

/* ================================= 4. client admin stays inside its client */

check("client admin sees only its own client", await countWhere(U_CA_ADMIN, "clients"), 1);
check("client admin sees only its own project", await countWhere(U_CA_ADMIN, "projects"), 1);
check(
  "client admin cannot see the agency roster",
  await countWhere(U_CA_ADMIN, "workspace_members"),
  0,
);
check(
  "client admin cannot see agency integration configuration",
  await countWhere(U_CA_ADMIN, "integration_configs"),
  0,
);
check(
  "client admin cannot see source archives",
  await countWhere(U_CA_ADMIN, "project_sources"),
  0,
);
check(
  "client admin cannot see scan rows",
  await countWhere(U_CA_ADMIN, "scans"),
  0,
);
check(
  "client admin sees only audit rows that name its client",
  await countWhere(U_CA_ADMIN, "audit_events"),
  1,
);
check(
  "client admin cannot update the client record",
  (
    await attempt(
      U_CA_ADMIN,
      "authenticated",
      `update public.clients set name = 'renamed' where id = $1 returning id`,
      [C_A1],
    )
  ).rows,
  0,
);
check(
  "client admin cannot update an agency-wide project",
  (
    await attempt(
      U_CA_ADMIN,
      "authenticated",
      `update public.projects set name = 'renamed' where id = $1 returning id`,
      [P_AG],
    )
  ).rows,
  0,
);
check(
  "client admin cannot create an agency project",
  (
    await attempt(
      U_CA_ADMIN,
      "authenticated",
      `insert into public.projects (workspace_id, client_id, name, created_by)
       values ($1, $2, 'client admin project', $3)`,
      [W_A, C_A1, U_CA_ADMIN],
    )
  ).ok,
  false,
);

const adminAddsViewer = await attempt(
  U_CA_ADMIN,
  "authenticated",
  `insert into public.client_members (client_id, workspace_id, user_id, email, role)
   values ($1, $2, $3, 'new@client-a.test', 'client_viewer') returning id`,
  [C_A1, W_A, U_NEW_CLIENT],
);
check("client admin can add a client viewer", adminAddsViewer.rows, 1);

const adminAddsAdmin = await attempt(
  U_CA_ADMIN,
  "authenticated",
  `insert into public.client_members (client_id, workspace_id, user_id, role)
   values ($1, $2, $3, 'client_admin')`,
  [C_A1, W_A, "40000000-0000-4000-8000-0000000000c2"],
);
check("client admin cannot grant client_admin", adminAddsAdmin.ok, false);

const adminAddsOtherClient = await attempt(
  U_CA_ADMIN,
  "authenticated",
  `insert into public.client_members (client_id, workspace_id, user_id, role)
   values ($1, $2, $3, 'client_viewer')`,
  [C_A2, W_A, "40000000-0000-4000-8000-0000000000c3"],
);
check("client admin cannot add a member to another client", adminAddsOtherClient.ok, false);

const adminPromotesSelf = await attempt(
  U_CA_ADMIN,
  "authenticated",
  `update public.client_members set role = 'client_admin'
   where client_id = $1 and user_id = $2 returning id`,
  [C_A1, U_CA_ADMIN],
);
check("client admin cannot change its own role", adminPromotesSelf.rows, 0);

const adminEditsViewer = await attempt(
  U_CA_ADMIN,
  "authenticated",
  `update public.client_members set email = 'updated@client-a.test'
   where client_id = $1 and user_id = $2 returning id`,
  [C_A1, U_CA_VIEWER],
);
check("client admin can edit a client viewer", adminEditsViewer.rows, 1);

/* ==================================== 5. cross-tenant combinations rejected */

const crossAgencyProject = await attempt(
  null,
  "authenticated",
  `insert into public.projects (workspace_id, client_id, name)
   values ($1, $2, 'cross agency project')`,
  [W_A, C_B1],
);
check("project with another agency's client is rejected", crossAgencyProject.ok, false);

const crossAgencyMember = await attempt(
  null,
  "authenticated",
  `insert into public.client_members (client_id, workspace_id, user_id, role)
   values ($1, $2, $3, 'client_viewer')`,
  [C_B1, W_A, U_NEW_CLIENT],
);
check("client membership with a mismatched workspace is rejected", crossAgencyMember.ok, false);

const crossWorkspaceFinding = await attempt(
  null,
  "authenticated",
  `insert into public.findings
     (workspace_id, project_id, title, fingerprint, scanner)
   values ($1, $2, 'mismatched finding', 'fp-cross', 'manual')`,
  [W_A, P_B1],
);
check("finding whose project belongs to another workspace is rejected", crossWorkspaceFinding.ok, false);

const crossWorkspaceScan = await attempt(
  null,
  "authenticated",
  `insert into public.scans (workspace_id, project_id, status)
   values ($1, $2, 'queued')`,
  [W_A, P_B1],
);
check("scan whose project belongs to another workspace is rejected", crossWorkspaceScan.ok, false);

const validClientProject = await attempt(
  U_OWNER_A,
  "authenticated",
  `insert into public.projects (workspace_id, client_id, name, created_by)
   values ($1, $2, 'valid client project', $3) returning id`,
  [W_A, C_A1, U_OWNER_A],
);
check("agency owner can assign a project to its own client", validClientProject.rows, 1);

const foreignAgencyProject = await attempt(
  U_OWNER_A,
  "authenticated",
  `insert into public.projects (workspace_id, client_id, name, created_by)
   values ($1, $2, 'foreign project', $3)`,
  [W_B, C_B1, U_OWNER_A],
);
check("agency owner cannot insert into another agency", foreignAgencyProject.ok, false);

const moveProjectToForeignClient = await attempt(
  U_OWNER_A,
  "authenticated",
  `update public.projects set client_id = $1 where id = $2 returning id`,
  [C_B1, P_AG],
);
check("agency owner cannot move a project to another agency's client", moveProjectToForeignClient.ok, false);

// RLS already stops an agency owner from touching the other agency's rows (0
// rows); the trigger is the second line of defence, so exercise it directly.
const moveProjectWorkspacePolicy = await attempt(
  U_OWNER_A,
  "authenticated",
  `update public.projects set workspace_id = $1 where id = $2 returning id`,
  [W_B, P_AG],
);
check("RLS blocks a project move to another agency", moveProjectWorkspacePolicy.ok, false);

const moveProjectWorkspace = await attemptSuperuser(
  `update public.projects set workspace_id = $1 where id = $2 returning id`,
  [W_B, P_AG],
);
check("a project cannot be moved to another workspace", moveProjectWorkspace.ok, false);

const moveClientWorkspace = await attemptSuperuser(
  `update public.clients set workspace_id = $1 where id = $2 returning id`,
  [W_B, C_A1],
);
check("a client cannot be moved to another workspace", moveClientWorkspace.ok, false);

// Clean up the valid project created above so later counts stay stable.
await db.exec(`delete from public.projects where name = 'valid client project';`);

/* ========================================== 6. revocation is immediate */

await db.exec(
  `update public.client_members set status = 'revoked'
   where client_id = '${C_A1}' and user_id = '${U_CA_VIEWER}';`,
);
check("revoked client viewer loses client access", await countWhere(U_CA_VIEWER, "clients"), 0);
check("revoked client viewer loses project access", await countWhere(U_CA_VIEWER, "projects"), 0);
check("revoked client viewer loses findings", await countWhere(U_CA_VIEWER, "findings"), 0);
check("revoked client viewer loses reports", await countWhere(U_CA_VIEWER, "reports"), 0);

await db.exec(
  `update public.client_members set status = 'active'
   where client_id = '${C_A1}' and user_id = '${U_CA_VIEWER}';`,
);
check("restored client viewer regains access", await countWhere(U_CA_VIEWER, "clients"), 1);

/* ================================== 7. existing workspace access preserved */

check("agency owner still sees every own project", await countWhere(U_OWNER_A, "projects"), 3);
check("agency analyst still sees every own project", await countWhere(U_ANALYST_A, "projects"), 3);
check("agency analyst still sees technical reports", await countWhere(U_ANALYST_A, "reports"), 3);
check(
  "agency analyst still sees raw evidence",
  await countWhere(U_ANALYST_A, "finding_evidence"),
  1,
);
check(
  "agency analyst still sees source archives",
  await countWhere(U_ANALYST_A, "project_sources"),
  1,
);
check("agency owner still sees scan rows", await countWhere(U_OWNER_A, "scans"), 1);

const ownerFindingUpdate = await attempt(
  U_OWNER_A,
  "authenticated",
  `update public.findings set status = 'triaged' where id = $1 returning id`,
  [F_A1],
);
check("agency owner can still triage a finding", ownerFindingUpdate.rows, 1);

const ownerProjectUpdate = await attempt(
  U_OWNER_A,
  "authenticated",
  `update public.projects set description = 'still editable' where id = $1 returning id`,
  [P_AG],
);
check("agency owner can still edit a project", ownerProjectUpdate.rows, 1);

/* =========================================== 8. anon and direct access */

check("anonymous caller sees no clients", await countWhere(null, "clients"), 0);
check("anonymous caller sees no projects", await countWhere(null, "projects"), 0);
check("anonymous caller sees no findings", await countWhere(null, "findings"), 0);
check("anonymous caller sees no reports", await countWhere(null, "reports"), 0);
check("anonymous caller sees no audit trail", await countWhere(null, "audit_events"), 0);

const anonInsert = await attempt(
  null,
  "anon",
  `insert into public.clients (workspace_id, name, slug)
   values ($1, 'anon client', 'anon-client')`,
  [W_A],
);
check("anonymous caller cannot insert a client", anonInsert.ok, false);

const anonFindingInsert = await attempt(
  null,
  "anon",
  `insert into public.findings
     (workspace_id, project_id, title, fingerprint, scanner)
   values ($1, $2, 'anon finding', 'fp-anon', 'manual')`,
  [W_A, P_A1],
);
check("anonymous caller cannot insert a finding", anonFindingInsert.ok, false);

/* ===================================== 9. existing scan quota untouched */

const quotaRls = await query(
  `select relrowsecurity from pg_class where oid = 'public.scan_quotas'::regclass`,
);
check("scan_quotas still has RLS enabled", quotaRls[0].relrowsecurity, true);

const anonQuotaExecute = await query(
  `select has_function_privilege(
     'anon',
     'public.consume_scan_quota(uuid, text, text, uuid)',
     'execute'
   ) as allowed`,
);
check("anonymous callers still cannot execute consume_scan_quota", anonQuotaExecute[0].allowed, false);

const anonHelpers = await query(
  `select has_function_privilege('anon', 'public.project_client_id(uuid)', 'execute') as project_client,
          has_function_privilege('anon', 'public.is_client_member(uuid)', 'execute') as client_member`,
);
check(
  "anonymous callers cannot execute the client helpers",
  [anonHelpers[0].project_client, anonHelpers[0].client_member],
  [false, false],
);

const quotaResults = [];
await asRole(U_QUOTA, "authenticated");
for (const key of ["agency-1", "agency-2", "agency-3", "agency-4"]) {
  const { rows } = await db.query(
    `select public.consume_scan_quota(null, $1, 'agency_test', null) as state`,
    [key],
  );
  quotaResults.push(rows[0].state);
}
const allowance = await db.query(`select public.scan_allowance() as state`);
await asSuperuser();

check("the daily allowance still accepts three scans", quotaResults.slice(0, 3).map((r) => r.accepted), [
  true,
  true,
  true,
]);
check("the fourth scan on the same IST day is still refused", quotaResults[3].accepted, false);
check("the allowance still reports a limit of three", allowance.rows[0].state.limit, 3);
check("the allowance is still locked after three scans", allowance.rows[0].state.remaining, 0);

/* ======================================= 10. audit coverage of mutations */

const auditActions = await query(
  `select action, entity_type, client_id, metadata
   from public.audit_events
   where action like 'client%'
   order by created_at asc, action asc`,
);
const actions = auditActions.map((row) => row.action);
check("client membership grant is audited", actions.includes("client_member.granted"), true);
check("client membership edit is audited", actions.includes("client_member.updated"), true);
check("client membership revocation is audited", actions.includes("client_member.revoked"), true);
check(
  "client audit rows carry the client id",
  auditActions.every((row) => row.client_id === C_A1),
  true,
);
const revokedEvent = auditActions.find((row) => row.action === "client_member.revoked");
check(
  "revocation audit records the previous status",
  revokedEvent?.metadata?.previous_status,
  "active",
);

await asSuperuser();
await db.close();

if (failures > 0) {
  console.error(`\n${failures} agency RLS check(s) failed`);
  process.exit(1);
}
console.log("\nAll agency RLS checks passed");
