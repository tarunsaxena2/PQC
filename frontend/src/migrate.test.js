// Run with: npm test
import assert from "node:assert/strict";
import { test } from "node:test";

import { createApi } from "./api.js";
import { createMockFetch } from "./mock.js";
import {
  applyLabel, chartPoints, defaultSelection, hasLevel, historyRows, isMigrationFinished, levelInfo, migrationSteps, resultHeadline,
  riskChange, saveBlob, selectedItems, toggleSelection,
} from "./migrate.js";
import { pollMigration } from "./poll.js";

const noWait = () => Promise.resolve();
const ITEMS = [
  { id: "a.py#A", file: "a.py", level: "A", applicable: true, default_selected: true },
  { id: "b.py#B", file: "b.py", level: "B", applicable: true, default_selected: false },
  { id: "c.py#C", file: "c.py", level: "C", applicable: false, default_selected: false },
];

// ---------- selection ----------
test("defaultSelection ticks level A only", () => {
  assert.deepEqual([...defaultSelection(ITEMS)], ["a.py#A"]);
});
test("toggleSelection adds and removes, never changes the input, and ignores level C", () => {
  const start = new Set(["a.py#A"]);
  const added = toggleSelection(start, ITEMS[1]);
  assert.deepEqual([...added].sort(), ["a.py#A", "b.py#B"]);
  assert.deepEqual([...start], ["a.py#A"]);
  assert.deepEqual([...toggleSelection(added, ITEMS[0])], ["b.py#B"]);
  assert.deepEqual([...toggleSelection(start, ITEMS[2])], ["a.py#A"]);
});
test("selectedItems never returns a suggestion, even if its id is in the set", () => {
  assert.deepEqual(selectedItems(ITEMS, new Set(["a.py#A", "c.py#C"])).map((i) => i.id), ["a.py#A"]);
  assert.equal(hasLevel(ITEMS, new Set(["b.py#B"]), "B"), true);
  assert.equal(hasLevel(ITEMS, new Set(["a.py#A"]), "B"), false);
});
test("applyLabel and levelInfo", () => {
  assert.equal(applyLabel(0), "Choose a patch to apply");
  assert.equal(applyLabel(1), "Apply 1 patch");
  assert.equal(applyLabel(3), "Apply 3 patches");
  assert.equal(levelInfo("A").short, "Safe auto-patch");
  assert.equal(levelInfo("?").name, "Level C");
});

// ---------- progress and results ----------
test("migrationSteps follows the status and drops the tests step when tests are off", () => {
  assert.deepEqual(migrationSteps({ status: "testing" }).map((s) => s.state), ["done", "active", "todo", "todo"]);
  assert.deepEqual(migrationSteps({ status: "queued" }).map((s) => s.state), ["todo", "todo", "todo", "todo"]);
  assert.deepEqual(migrationSteps({ status: "done" }).map((s) => s.state), ["done", "done", "done", "done"]);
  assert.deepEqual(migrationSteps({ status: "rescanning" }, false).map((s) => s.key), ["applying", "rescanning", "done"]);
});
test("a rolled-back run stops at the tests step", () => {
  assert.deepEqual(migrationSteps({ status: "rolled_back" }).map((s) => s.state), ["done", "active", "todo", "todo"]);
});
test("riskChange says fell, same, rose and unknown", () => {
  assert.equal(riskChange(71, 48).direction, "fell");
  assert.equal(riskChange(71, 48).delta, -23);
  assert.match(riskChange(71, 48).text, /fell by 23/);
  assert.equal(riskChange(50, 50).direction, "same");
  assert.equal(riskChange(40, 45.5).direction, "rose");
  assert.equal(riskChange(null, 10).known, false);
});
test("isMigrationFinished and resultHeadline", () => {
  for (const s of ["done", "rolled_back", "failed"]) assert.equal(isMigrationFinished({ status: s }), true);
  for (const s of ["queued", "applying", "testing", "rescanning"]) assert.equal(isMigrationFinished({ status: s }), false);
  assert.equal(isMigrationFinished(null), false);
  assert.equal(resultHeadline({ status: "rolled_back" }).tone, "bad");
  assert.equal(resultHeadline({ status: "done" }).tone, "good");
});
test("saveBlob creates a link with the file name and cleans up", () => {
  const log = [];
  const doc = { createElement: () => ({ click: () => log.push("click"), remove: () => log.push("remove"), set href(v) { log.push("href " + v); }, set download(v) { log.push("name " + v); } }),
                body: { appendChild: () => log.push("append") } };
  const urlApi = { createObjectURL: () => "blob:x", revokeObjectURL: (u) => log.push("revoke " + u) };
  saveBlob(new Blob(["x"]), "p.zip", doc, urlApi);
  assert.deepEqual(log, ["href blob:x", "name p.zip", "append", "click", "remove", "revoke blob:x"]);
});

// ---------- history chart ----------
const SCANS = [
  { id: 1, risk_score: 71, kind: "upload" }, { id: 2, risk_score: null, kind: "upload" }, { id: 3, risk_score: 48, kind: "patched" },
];
test("chartPoints skips scans without a score, spreads x evenly and draws a higher score higher on the screen", () => {
  const c = chartPoints(SCANS, { width: 400, height: 200, pad: 20 });
  assert.equal(c.points.length, 2);
  assert.equal(c.points[0].x, 20);
  assert.equal(c.points[1].x, 380);
  assert.ok(c.points[0].y < c.points[1].y);                                 // 71 is drawn above 48 (a smaller y is higher up)
  assert.match(c.path, /^M20,.* L380,/);
  assert.deepEqual(c.ticks.map((t) => t.value), [0, 25, 50, 75, 100]);
});
test("chartPoints: one scan is centred and no scan gives an empty path", () => {
  assert.equal(chartPoints([{ id: 1, risk_score: 10 }], { width: 400, height: 200, pad: 20 }).points[0].x, 200);
  assert.equal(chartPoints([]).path, "");
});
test("chartPoints clamps scores into 0-100", () => {
  const c = chartPoints([{ id: 1, risk_score: 150 }, { id: 2, risk_score: -5 }], { width: 100, height: 100, pad: 10 });
  assert.equal(c.points[0].y, 10);
  assert.equal(c.points[1].y, 90);
});
test("historyRows: change against the previous SCORED scan", () => {
  assert.deepEqual(historyRows(SCANS).map((r) => r.delta), [null, null, -23]);
});

// ---------- the whole flow against the demo server ----------
class Memory { constructor() { this.m = new Map(); } getItem(k) { return this.m.get(k) ?? null; } setItem(k, v) { this.m.set(k, String(v)); } removeItem(k) { this.m.delete(k); } }

async function ready() {
  const api = createApi({ baseUrl: "http://api", storage: new Memory(), fetchImpl: createMockFetch({ seed: true }) });
  await api.login("demo@example.com", "correct horse");
  const [project] = await api.listProjects();
  const scan = await api.uploadScan(project.id, new File(["PK"], "app.zip"));
  return { api, project, scan };
}

test("flow: plan is a dry run with A, B and C items", async () => {
  const { api, scan } = await ready();
  const plan = await api.migratePlan(scan.id);
  assert.equal(plan.dry_run, true);
  assert.deepEqual(plan.items.map((i) => i.level), ["A", "B", "C"]);
  assert.deepEqual([...defaultSelection(plan.items)], ["utils/hash.py#A"]);
});
test("flow: apply level A, poll to done, risk falls, download works, history has two scans", async () => {
  const { api, project, scan } = await ready();
  const started = await api.migrate(scan.id, ["utils/hash.py#A"], true);
  assert.equal(started.status, "queued");
  const seen = [];
  const done = await pollMigration(api.getMigration, started.id, { sleep: noWait, onUpdate: (m) => seen.push(m.status) });
  assert.deepEqual(seen, ["applying", "testing", "rescanning", "done"]);
  assert.equal(done.status, "done");
  assert.ok(done.risk_after < done.risk_before && done.new_scan_id);
  const { blob, filename } = await api.downloadPatched(done.id);
  assert.equal(filename, "demo-patched.zip");
  assert.ok(blob.size > 0);
  const history = await api.listProjectScans(project.id);
  assert.deepEqual(history.map((s) => s.kind), ["upload", "patched"]);
  assert.equal(history[1].parent_scan_id, scan.id);
});
test("flow: the demo's level B patch breaks the tests and is rolled back, with output and no download", async () => {
  const { api, scan } = await ready();
  const started = await api.migrate(scan.id, ["utils/hash.py#A", "auth/keys.py#B"], true);
  const end = await pollMigration(api.getMigration, started.id, { sleep: noWait });
  assert.equal(end.status, "rolled_back");
  assert.match(end.reason, /rolled back/);
  assert.equal(end.tests.patched.status, "failed");
  await assert.rejects(api.downloadPatched(end.id), { status: 409 });
});
test("flow: with tests off the same selection is applied", async () => {
  const { api, scan } = await ready();
  const started = await api.migrate(scan.id, ["auth/keys.py#B"], false);
  assert.equal((await pollMigration(api.getMigration, started.id, { sleep: noWait })).status, "done");
});
test("flow: suggestion-only, unknown and empty selections are 400", async () => {
  const { api, scan } = await ready();
  await assert.rejects(api.migrate(scan.id, ["api/tokens.py#C"]), { status: 400 });
  await assert.rejects(api.migrate(scan.id, ["nope.py#A"]), { status: 400 });
  await assert.rejects(api.migrate(scan.id, []), { status: 400 });
});
test("flow: another user's migration is a 404 and polling stops on a 401", async () => {
  const { api, scan } = await ready();
  const started = await api.migrate(scan.id, ["utils/hash.py#A"]);
  await assert.rejects(api.getMigration(999), { status: 404 });
  const broken = createApi({ baseUrl: "http://api", storage: Object.assign(new Memory(), { getItem: () => "mock-token-999" }), fetchImpl: createMockFetch({ seed: true }) });
  await assert.rejects(pollMigration(broken.getMigration, started.id, { sleep: noWait }), { status: 401 });
});
test("pollMigration: aborting stops quietly", async () => {
  const c = new AbortController();
  const out = await pollMigration(async () => { c.abort(); return { status: "applying" }; }, 1, { signal: c.signal, sleep: noWait });
  assert.equal(out, null);
});
