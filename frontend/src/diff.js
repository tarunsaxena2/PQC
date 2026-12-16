// diff.js - read a unified diff (what the migrate API returns) into lines the page can colour. Plain JavaScript.
//
//   splitDiff(text)   -> [{ path, isNew, lines: [{ kind, text, oldNo, newNo }] }]   one entry per file in the diff
//   countChanges(file) -> { added, removed }
//
// kind: "add" (green), "del" (red), "ctx" (unchanged), "hunk" (the @@ line). The ---/+++ header lines are not shown.

const HUNK = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/;

export function splitDiff(text) {
  const files = [];
  let current = null;
  let oldNo = 0;
  let newNo = 0;
  for (const raw of (text || "").split("\n")) {
    if (raw.startsWith("--- ")) {
      current = { path: "", isNew: raw.startsWith("--- /dev/null"), lines: [] };
      files.push(current);
      continue;
    }
    if (!current) continue;
    if (raw.startsWith("+++ ")) {
      current.path = raw.slice(4).replace(/^b\//, "");
      continue;
    }
    const hunk = HUNK.exec(raw);
    if (hunk) {
      oldNo = Number(hunk[1]);
      newNo = Number(hunk[2]);
      current.lines.push({ kind: "hunk", text: raw, oldNo: null, newNo: null });
    } else if (raw.startsWith("+")) {
      current.lines.push({ kind: "add", text: raw.slice(1), oldNo: null, newNo: newNo++ });
    } else if (raw.startsWith("-")) {
      current.lines.push({ kind: "del", text: raw.slice(1), oldNo: oldNo++, newNo: null });
    } else if (raw.startsWith(" ")) {
      current.lines.push({ kind: "ctx", text: raw.slice(1), oldNo: oldNo++, newNo: newNo++ });
    }
    // "\\ No newline at end of file" and the empty last piece are ignored
  }
  return files;
}

export function countChanges(file) {
  let added = 0;
  let removed = 0;
  for (const line of file.lines) {
    if (line.kind === "add") added += 1;
    if (line.kind === "del") removed += 1;
  }
  return { added, removed };
}
