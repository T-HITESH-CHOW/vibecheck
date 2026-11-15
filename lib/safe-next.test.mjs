import assert from "node:assert/strict";
import test from "node:test";

import { safeNextPath } from "./safe-next.ts";

test("relative in-app destinations are preserved", () => {
  assert.equal(safeNextPath("/app/projects"), "/app/projects");
  assert.equal(safeNextPath("/app/findings?projectId=abc"), "/app/findings?projectId=abc");
});

test("open redirect shapes fall back to the console", () => {
  assert.equal(safeNextPath("//evil.test"), "/app");
  assert.equal(safeNextPath("/\\evil.test"), "/app");
  assert.equal(safeNextPath("https://evil.test/app"), "/app");
  assert.equal(safeNextPath("javascript:alert(1)"), "/app");
  assert.equal(safeNextPath(" /app"), "/app");
  assert.equal(safeNextPath(null), "/app");
  assert.equal(safeNextPath(undefined, "/login"), "/login");
});
