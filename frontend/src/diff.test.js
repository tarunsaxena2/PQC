// Run with: npm test
import assert from "node:assert/strict";
import { test } from "node:test";

import { countChanges, splitDiff } from "./diff.js";

const DIFF = [
  "--- a/app/a.py", "+++ b/app/a.py", "@@ -3,3 +3,3 @@", " import hashlib", "-    return hashlib.sha1(x)", "+    return hashlib.sha256(x)", " done",
  "--- /dev/null", "+++ b/app/pqc_hybrid.py", "@@ -0,0 +1,2 @@", "+import os", "+import hashlib", "",
].join("\n");

test("splitDiff: one entry per file, with the path and whether it is new", () => {
  const files = splitDiff(DIFF);
  assert.deepEqual(files.map((f) => [f.path, f.isNew]), [["app/a.py", false], ["app/pqc_hybrid.py", true]]);
});
test("splitDiff: kinds and line numbers follow the hunk header", () => {
  const [a] = splitDiff(DIFF);
  assert.deepEqual(a.lines.map((l) => l.kind), ["hunk", "ctx", "del", "add", "ctx"]);
  assert.deepEqual(a.lines.slice(1).map((l) => [l.oldNo, l.newNo]), [[3, 3], [4, null], [null, 4], [5, 5]]);
  assert.equal(a.lines[3].text, "    return hashlib.sha256(x)");
});
test("splitDiff: a new file has only added lines numbered from 1", () => {
  const [, b] = splitDiff(DIFF);
  assert.deepEqual(b.lines.filter((l) => l.kind === "add").map((l) => l.newNo), [1, 2]);
});
test("countChanges", () => {
  assert.deepEqual(countChanges(splitDiff(DIFF)[0]), { added: 1, removed: 1 });
  assert.deepEqual(countChanges(splitDiff(DIFF)[1]), { added: 2, removed: 0 });
});
test("splitDiff: empty or missing text gives no files", () => {
  assert.deepEqual(splitDiff(""), []);
  assert.deepEqual(splitDiff(null), []);
});
test("splitDiff: a line that only looks like markup stays plain text", () => {
  const [f] = splitDiff("--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-a\n+<script>alert(1)</script>\n");
  assert.equal(f.lines[2].text, "<script>alert(1)</script>");
});
