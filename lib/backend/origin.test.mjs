import assert from "node:assert/strict";
import test from "node:test";

import { chooseBackendOrigin, isLocalHostname } from "./origin.ts";

test("a configured backend origin is used as-is", () => {
  const result = chooseBackendOrigin({
    configured: "https://vibecheck-api.example.com",
    pageHost: "vibecheck-kange1.vercel.app",
  });
  assert.deepEqual(result, { origin: "https://vibecheck-api.example.com", problem: null });
});

test("the runtime-injected value is the fallback", () => {
  const result = chooseBackendOrigin({
    configured: "",
    injected: "https://api.example.com/",
    pageHost: "example.com",
  });
  assert.equal(result.origin, "https://api.example.com");
  assert.equal(result.problem, null);
});

test("missing configuration names the variable", () => {
  const result = chooseBackendOrigin({ configured: "", injected: "", pageHost: "x.test" });
  assert.equal(result.origin, null);
  assert.match(result.problem, /NEXT_PUBLIC_BACKEND_URL/);
  assert.match(result.problem, /BACKEND_PUBLIC_URL/);
});

test("a malformed origin is reported instead of guessed", () => {
  for (const value of ["vibecheck-api", "ftp://example.com", "javascript:alert(1)"]) {
    const result = chooseBackendOrigin({ configured: value, pageHost: "x.test" });
    assert.equal(result.origin, null, value);
    assert.match(result.problem, /not a valid http\(s\) origin/);
  }
});

test("a localhost backend is refused on a public site", () => {
  const result = chooseBackendOrigin({
    configured: "http://localhost:8000",
    pageHost: "vibecheck-kange1.vercel.app",
  });
  assert.equal(result.origin, null);
  assert.match(result.problem, /only reachable during local development/);
});

test("localhost stays usable during local development", () => {
  const result = chooseBackendOrigin({
    configured: "http://127.0.0.1:8000",
    pageHost: "localhost",
  });
  assert.equal(result.origin, "http://127.0.0.1:8000");
  assert.equal(result.problem, null);
});

test("local hostnames are recognised", () => {
  for (const host of ["localhost", "127.0.0.1", "0.0.0.0", "[::1]", "::1"]) {
    assert.equal(isLocalHostname(host), true, host);
  }
  assert.equal(isLocalHostname("vibecheck.dev"), false);
});
