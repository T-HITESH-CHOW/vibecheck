import assert from "node:assert/strict";
import test from "node:test";

const NAMES = [
  "NEXT_PUBLIC_SUPABASE_URL",
  "SUPABASE_URL",
  "NEXT_PUBLIC_SUPABASE_ANON_KEY",
  "NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY",
  "SUPABASE_ANON_KEY",
  "SUPABASE_PUBLISHABLE_KEY",
];

function clearEnv() {
  for (const name of NAMES) delete process.env[name];
}

/** Import a fresh copy of the module so module-scope constants re-evaluate. */
async function load(caseName) {
  return import(`./env.ts?case=${caseName}`);
}

// A real-shaped but expired HS256 JWT with role=service_role. Not a credential.
const SERVICE_ROLE_JWT = [
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
  "eyJyb2xlIjoic2VydmljZV9yb2xlIiwiaXNzIjoic3VwYWJhc2UifQ",
  "c2lnbmF0dXJl",
].join(".");

test("nothing configured reports both missing variables", async () => {
  clearEnv();
  const env = await load("empty");
  assert.equal(env.supabasePublicConfig(), null);
  assert.equal(env.supabaseConfigured(), false);
  assert.match(env.supabaseConfigProblem(), /NEXT_PUBLIC_SUPABASE_URL/);
});

test("a URL without a key names the key", async () => {
  clearEnv();
  process.env.NEXT_PUBLIC_SUPABASE_URL = "https://example.supabase.co";
  const env = await load("url-only");
  assert.equal(env.supabaseConfigured(), false);
  assert.match(env.supabaseConfigProblem(), /publishable key is missing/);
});

test("a key without a URL names the URL", async () => {
  clearEnv();
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY = "sb_publishable_test";
  const env = await load("key-only");
  assert.match(env.supabaseConfigProblem(), /URL is missing/);
});

test("public variables configure the client", async () => {
  clearEnv();
  process.env.NEXT_PUBLIC_SUPABASE_URL = "https://example.supabase.co";
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY = "sb_publishable_test";
  const env = await load("public");
  assert.equal(env.supabaseConfigured(), true);
  assert.deepEqual(env.supabasePublicConfig(), {
    url: "https://example.supabase.co",
    key: "sb_publishable_test",
  });
});

test("server-only names configure the client too", async () => {
  clearEnv();
  process.env.SUPABASE_URL = "https://example.supabase.co";
  process.env.SUPABASE_ANON_KEY = "sb_publishable_test";
  const env = await load("server-names");
  assert.equal(env.supabaseConfigured(), true);
});

test("the publishable-key name is accepted", async () => {
  clearEnv();
  process.env.NEXT_PUBLIC_SUPABASE_URL = "https://example.supabase.co";
  process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY = "sb_publishable_test";
  const env = await load("publishable");
  assert.equal(env.supabaseConfigured(), true);
});

test("a service-role key is refused rather than used", async () => {
  clearEnv();
  process.env.NEXT_PUBLIC_SUPABASE_URL = "https://example.supabase.co";
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY = SERVICE_ROLE_JWT;
  const env = await load("service-role");
  assert.equal(env.supabaseConfigured(), false);
  assert.match(env.supabaseConfigProblem(), /service-role key/);
});

test("a non-http URL is rejected", async () => {
  clearEnv();
  process.env.NEXT_PUBLIC_SUPABASE_URL = "example.supabase.co";
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY = "sb_publishable_test";
  const env = await load("bad-url");
  assert.equal(env.supabaseConfigured(), false);
  assert.match(env.supabaseConfigProblem(), /not a valid http/);
});
