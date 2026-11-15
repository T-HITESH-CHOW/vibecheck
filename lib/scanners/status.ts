/**
 * One mapping from backend execution states to what the console prints.
 *
 * The backend distinguishes a queue state, a scanner that ran, one that was
 * skipped because it is not installed, one that timed out and one that was
 * cancelled. The UI must never collapse those into "done".
 */

export type ScanState =
  | "pending"
  | "preparing"
  | "running"
  | "completed"
  | "failed"
  | "timed_out"
  | "cancelled"
  | "skipped"
  | "unknown";

export type ScanTone = "live" | "danger" | "warn" | "muted";

const STATE_MAP: Record<string, ScanState> = {
  queued: "pending",
  pending: "pending",
  preparing: "preparing",
  running: "running",
  completed: "completed",
  ran: "completed",
  failed: "failed",
  error: "failed",
  timeout: "timed_out",
  "timed out": "timed_out",
  timed_out: "timed_out",
  cancelled: "cancelled",
  canceled: "cancelled",
  skipped: "skipped",
};

const LABELS: Record<ScanState, string> = {
  pending: "Pending",
  preparing: "Preparing",
  running: "Running",
  completed: "Completed",
  failed: "Failed",
  timed_out: "Timed out",
  cancelled: "Cancelled",
  skipped: "Not run",
  unknown: "Unknown",
};

const TONES: Record<ScanState, ScanTone> = {
  pending: "warn",
  preparing: "warn",
  running: "warn",
  completed: "live",
  failed: "danger",
  timed_out: "danger",
  cancelled: "muted",
  skipped: "muted",
  unknown: "muted",
};

export function scanState(status: string | null | undefined): ScanState {
  if (!status) return "unknown";
  return STATE_MAP[status.trim().toLowerCase()] ?? "unknown";
}

export function stateLabel(status: string | null | undefined): string {
  return LABELS[scanState(status)];
}

export function stateTone(status: string | null | undefined): ScanTone {
  return TONES[scanState(status)];
}

/** A skipped or cancelled check is not a clean result. */
export function stateIsConclusive(status: string | null | undefined): boolean {
  const state = scanState(status);
  return state === "completed" || state === "failed" || state === "timed_out";
}

export function formatDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || Number.isNaN(ms)) return "—";
  if (ms < 1000) return `${Math.max(1, Math.round(ms))} ms`;
  const seconds = ms / 1000;
  if (seconds < 60) return `${seconds.toFixed(1)} s`;
  const minutes = Math.floor(seconds / 60);
  return `${minutes}m ${Math.round(seconds % 60)}s`;
}

export type ScannerReadinessInput = {
  available: boolean;
  healthy: boolean;
  detail?: string | null;
};

export type ScannerReadiness = {
  label: string;
  tone: ScanTone;
  blocked: boolean;
};

export function scannerReadiness(scanner: ScannerReadinessInput): ScannerReadiness {
  if (!scanner.available) {
    return { label: "Not installed", tone: "danger", blocked: true };
  }
  if (!scanner.healthy) {
    return { label: "Unhealthy", tone: "danger", blocked: true };
  }
  return { label: "Ready", tone: "live", blocked: false };
}
