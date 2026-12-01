import assert from "node:assert/strict";
import test from "node:test";

import {
  reportAccessToken,
  verifyReportAccess,
  withReportToken,
} from "./report-token.ts";

const SCAN = "11111111-1111-4111-8111-111111111111";
const OWNER = "22222222-2222-4222-8222-222222222222";
const STRANGER = "33333333-3333-4333-8333-333333333333";

test("a token is accepted for the scan and user it was issued for", () => {
  const token = reportAccessToken(SCAN, OWNER);
  assert.ok(token);
  assert.equal(verifyReportAccess(SCAN, OWNER, token), true);
});

test("a token is refused for another user, another scan, or no token", () => {
  const token = reportAccessToken(SCAN, OWNER);
  assert.equal(verifyReportAccess(SCAN, STRANGER, token), false);
  assert.equal(
    verifyReportAccess("44444444-4444-4444-8444-444444444444", OWNER, token),
    false,
  );
  assert.equal(verifyReportAccess(SCAN, OWNER, null), false);
  assert.equal(verifyReportAccess(SCAN, OWNER, "nonsense"), false);
  assert.equal(verifyReportAccess(SCAN, OWNER, "123."), false);
});

test("a tampered signature or timestamp is refused", () => {
  const token = reportAccessToken(SCAN, OWNER);
  const [stamp, signature] = token!.split(".");
  assert.equal(
    verifyReportAccess(SCAN, OWNER, `${stamp}.${signature.slice(0, -1)}A`),
    false,
  );
  const later = String(Number(stamp) + 1000);
  assert.equal(
    verifyReportAccess(SCAN, OWNER, `${later}.${signature}`),
    false,
  );
});

test("a token expires after a day", () => {
  const issued = Date.now() - 25 * 60 * 60 * 1000;
  const token = reportAccessToken(SCAN, OWNER, issued);
  assert.equal(verifyReportAccess(SCAN, OWNER, token), false);
});

test("a future timestamp beyond clock skew is refused", () => {
  const token = reportAccessToken(SCAN, OWNER, Date.now() + 10 * 60 * 1000);
  assert.equal(verifyReportAccess(SCAN, OWNER, token), false);
});

test("the token is appended without dropping an existing query", () => {
  assert.equal(withReportToken("/api/scan/x/pdf", "abc"), "/api/scan/x/pdf?token=abc");
  assert.equal(withReportToken("/api/scan/x/html?v=1", "abc"), "/api/scan/x/html?v=1&token=abc");
});
