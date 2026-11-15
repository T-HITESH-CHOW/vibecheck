/**
 * Turn a stored unified diff into side-by-side rows.
 *
 * Only what the patch actually says is shown: context lines appear on both
 * sides, removals only on the left, additions only on the right. A diff that
 * fails to parse renders as raw lines rather than pretending to be a structured
 * comparison.
 */

export type DiffRow = {
  kind: "context" | "removed" | "added";
  oldNumber: number | null;
  oldText: string | null;
  newNumber: number | null;
  newText: string | null;
};

export type DiffFile = { header: string; rows: DiffRow[] };

const HUNK = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/;

export function parseDiff(diff: string): DiffFile[] {
  const files: DiffFile[] = [];
  let current: DiffFile | null = null;
  let oldNumber = 0;
  let newNumber = 0;

  for (const raw of diff.replace(/\r\n/g, "\n").split("\n")) {
    if (raw.startsWith("--- ") || raw.startsWith("+++ ") || raw.startsWith("diff --git ")) {
      if (raw.startsWith("+++ ") || !current) {
        if (current) continue;
        current = { header: raw.replace(/^\+\+\+ /, "").replace(/^b\//, ""), rows: [] };
        files.push(current);
      }
      continue;
    }

    const hunk = HUNK.exec(raw);
    if (hunk) {
      oldNumber = Number(hunk[1]);
      newNumber = Number(hunk[2]);
      if (!current) {
        current = { header: "patch", rows: [] };
        files.push(current);
      }
      continue;
    }

    if (!current) {
      current = { header: "patch", rows: [] };
      files.push(current);
    }

    if (raw.startsWith("+")) {
      current.rows.push({
        kind: "added",
        oldNumber: null,
        oldText: null,
        newNumber,
        newText: raw.slice(1),
      });
      newNumber += 1;
    } else if (raw.startsWith("-")) {
      current.rows.push({
        kind: "removed",
        oldNumber,
        oldText: raw.slice(1),
        newNumber: null,
        newText: null,
      });
      oldNumber += 1;
    } else if (raw.startsWith(" ") || raw === "") {
      current.rows.push({
        kind: "context",
        oldNumber,
        oldText: raw.slice(1),
        newNumber,
        newText: raw.slice(1),
      });
      oldNumber += 1;
      newNumber += 1;
    }
  }

  return files;
}

export function diffStats(diff: string): { additions: number; deletions: number } {
  let additions = 0;
  let deletions = 0;
  for (const raw of diff.replace(/\r\n/g, "\n").split("\n")) {
    if (raw.startsWith("+++") || raw.startsWith("---")) continue;
    if (raw.startsWith("+")) additions += 1;
    if (raw.startsWith("-")) deletions += 1;
  }
  return { additions, deletions };
}
