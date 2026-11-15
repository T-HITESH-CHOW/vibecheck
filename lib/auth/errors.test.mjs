import assert from "node:assert/strict";
import test from "node:test";

import {
  callbackErrorMessage,
  friendlyAuthError,
  isDuplicateSignup,
  validateEmail,
  validatePassword,
} from "./errors.ts";

test("provider errors become actionable copy", () => {
  assert.equal(
    friendlyAuthError("Invalid login credentials"),
    "Email or password is incorrect.",
  );
  assert.equal(
    friendlyAuthError("Email not confirmed"),
    "Confirm your email address first — the link is in your inbox.",
  );
  assert.equal(
    friendlyAuthError("User already registered"),
    "That email already has an account. Sign in instead.",
  );
  assert.equal(friendlyAuthError("Something unexpected"), "Something unexpected");
});

test("email validation rejects malformed addresses", () => {
  assert.equal(validateEmail("dev@example.com"), null);
  assert.match(validateEmail("dev@example"), /valid email/);
  assert.match(validateEmail("dev example.com"), /valid email/);
  assert.match(validateEmail(""), /valid email/);
});

test("password validation enforces the same minimum as the form", () => {
  assert.equal(validatePassword("12345678"), null);
  assert.match(validatePassword("1234567"), /at least 8/);
});

test("a signup that returns no identities is a duplicate", () => {
  assert.equal(isDuplicateSignup({ identities: [] }), true);
  assert.equal(isDuplicateSignup({ identities: [{ id: "x" }] }), false);
  assert.equal(isDuplicateSignup(null), false);
});

test("callback error codes are explained, unknown codes are generic", () => {
  assert.match(callbackErrorMessage("missing_code") ?? "", /incomplete or was already used/);
  assert.match(callbackErrorMessage("callback_failed") ?? "", /invalid or has expired/);
  assert.match(callbackErrorMessage("something_else") ?? "", /could not be used/);
  assert.equal(callbackErrorMessage(null), null);
});
