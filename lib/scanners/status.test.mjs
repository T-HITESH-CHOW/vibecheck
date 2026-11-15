import assert from "node:assert/strict";
import test from "node:test";

import {
  formatDuration,
  scanState,
  scannerReadiness,
  stateIsConclusive,
  stateLabel,
  stateTone,
} from "./status.ts";

test("backend job statuses map to distinct states", () => {
  assert.equal(scanState("queued"), "pending");
  assert.equal(scanState("preparing"), "preparing");
  assert.equal(scanState("running"), "running");
  assert.equal(scanState("completed"), "completed");
  assert.equal(scanState("failed"), "failed");
  assert.equal(scanState("timeout"), "timed_out");
  assert.equal(scanState("cancelled"), "cancelled");
  assert.equal(scanState("skipped"), "skipped");
  assert.equal(scanState("RAN"), "completed");
  assert.equal(scanState("something-new"), "unknown");
  assert.equal(scanState(null), "unknown");
});

test("a skipped scanner is not shown as completed", () => {
  assert.equal(stateLabel("skipped"), "Not run");
  assert.equal(stateLabel("ran"), "Completed");
  assert.equal(stateTone("skipped"), "muted");
  assert.equal(stateTone("timeout"), "danger");
  assert.equal(stateTone("queued"), "warn");
  assert.notEqual(stateTone("skipped"), stateTone("completed"));
});

test("only finished executions count as conclusive", () => {
  assert.equal(stateIsConclusive("completed"), true);
  assert.equal(stateIsConclusive("failed"), true);
  assert.equal(stateIsConclusive("timeout"), true);
  assert.equal(stateIsConclusive("skipped"), false);
  assert.equal(stateIsConclusive("cancelled"), false);
  assert.equal(stateIsConclusive("running"), false);
});

test("durations render without inventing a value", () => {
  assert.equal(formatDuration(null), "—");
  assert.equal(formatDuration(undefined), "—");
  assert.equal(formatDuration(420), "420 ms");
  assert.equal(formatDuration(2400), "2.4 s");
  assert.equal(formatDuration(95_000), "1m 35s");
});

test("readiness requires both availability and health", () => {
  assert.equal(scannerReadiness({ available: true, healthy: true }).label, "Ready");
  assert.equal(
    scannerReadiness({ available: false, healthy: false }).blocked,
    true,
  );
  assert.equal(
    scannerReadiness({ available: true, healthy: false }).label,
    "Unhealthy",
  );
});
