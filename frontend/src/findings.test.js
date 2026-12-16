// Run with: npm test
import assert from "node:assert/strict";
import { test } from "node:test";

import { badgeClasses, countBySeverity, filterFindings, isFinished, sortFindings, statusLabel, zipProblem } from "./findings.js";

const F = (id, file, line, risk, severity, hndl_flag = false, algo = "RSA") => ({ id, file, line, risk, severity, hndl_flag, algo, rule_id: "R" + id });
const ITEMS = [
  F(1, "b/keys.py", 10, 40, "Medium"),
  F(2, "a/Auth.py", 5, 90, "Critical", true),
  F(3, "a/auth.py", 2, 90, "Critical"),
  F(4, "c/x.py", 1, 10, "Low", false, "AES"),
];

test("sortFindings: risk descending, ties by file then line", () => {
  assert.deepEqual(sortFindings(ITEMS, "risk", "desc").map((f) => f.id), [3, 2, 1, 4]);
});
test("sortFindings: ascending and text columns ignore case", () => {
  assert.deepEqual(sortFindings(ITEMS, "file", "asc").map((f) => f.id), [3, 2, 1, 4]);
  assert.deepEqual(sortFindings(ITEMS, "risk", "asc").map((f) => f.id), [4, 1, 3, 2]);
});
test("sortFindings: severity sorts by rank, not alphabet; hndl puts true first when descending", () => {
  assert.deepEqual(sortFindings(ITEMS, "severity", "desc").map((f) => f.severity), ["Critical", "Critical", "Medium", "Low"]);
  assert.equal(sortFindings(ITEMS, "hndl_flag", "desc")[0].id, 2);
});
test("sortFindings: an unknown column falls back to risk, and the input is not changed", () => {
  const copy = [...ITEMS];
  assert.deepEqual(sortFindings(ITEMS, "nope").map((f) => f.id), [3, 2, 1, 4]);
  assert.deepEqual(ITEMS, copy);
});
test("filterFindings: severity, file substring (any case), hndl only, and all together", () => {
  assert.deepEqual(filterFindings(ITEMS, { severity: "Critical" }).map((f) => f.id), [2, 3]);
  assert.deepEqual(filterFindings(ITEMS, { file: " AUTH " }).map((f) => f.id), [2, 3]);
  assert.deepEqual(filterFindings(ITEMS, { hndlOnly: true }).map((f) => f.id), [2]);
  assert.deepEqual(filterFindings(ITEMS, { severity: "Low", file: "a/" }), []);
  assert.equal(filterFindings(ITEMS).length, 4);
});
test("countBySeverity", () => {
  assert.deepEqual(countBySeverity(ITEMS), { Critical: 2, High: 0, Medium: 1, Low: 1 });
});
test("badgeClasses has a colour per severity and a neutral default", () => {
  assert.match(badgeClasses("Critical"), /red/);
  assert.match(badgeClasses("Low"), /green/);
  assert.match(badgeClasses("???"), /slate/);
});
test("zipProblem: accepts a normal zip, explains every refusal", () => {
  assert.equal(zipProblem({ name: "Project.ZIP", size: 1000 }), "");
  assert.match(zipProblem(null), /Choose/);
  assert.match(zipProblem({ name: "a.rar", size: 10 }), /not a \.zip/);
  assert.match(zipProblem({ name: "a.zip", size: 0 }), /empty/);
  assert.match(zipProblem({ name: "a.zip", size: 51 * 1024 * 1024 }), /larger than 50 MB/);
});
test("statusLabel and isFinished", () => {
  assert.match(statusLabel({ status: "running", progress: 40 }), /40%/);
  assert.match(statusLabel({ status: "done", total_findings: 7 }), /7 findings/);
  assert.equal(statusLabel({ status: "failed" }), "Scan failed");
  assert.equal(isFinished({ status: "queued" }), false);
  assert.equal(isFinished({ status: "failed" }), true);
  assert.equal(isFinished(null), false);
});
