// Run with: npm test
import assert from "node:assert/strict";
import { test } from "node:test";

import { ApiError, createApi } from "./api.js";
import { createMockFetch } from "./mock.js";
import { pollScan } from "./poll.js";

const noWait = () => Promise.resolve();
const scan = (status, progress = 0) => ({ id: 1, status, progress });
const sequence = (...steps) => { let i = 0; return async () => { const s = steps[Math.min(i++, steps.length - 1)]; if (s instanceof Error) throw s; return s; }; };

test("pollScan: follows queued, running, done and reports every update", async () => {
  const seen = [];
  const last = await pollScan(sequence(scan("queued"), scan("running", 50), scan("done", 100)), 1, { onUpdate: (s) => seen.push(s.status), sleep: noWait });
  assert.equal(last.status, "done");
  assert.deepEqual(seen, ["queued", "running", "done"]);
});
test("pollScan: a failed scan is a normal result", async () => {
  const last = await pollScan(sequence(scan("running", 30), { ...scan("failed", 30), error: "bad zip" }), 1, { sleep: noWait });
  assert.equal(last.status, "failed");
  assert.equal(last.error, "bad zip");
});
test("pollScan: waits the interval between polls", async () => {
  const waits = [];
  await pollScan(sequence(scan("queued"), scan("done", 100)), 1, { intervalMs: 2000, sleep: async (ms) => { waits.push(ms); } });
  assert.deepEqual(waits, [2000]);
});
test("pollScan: retries a lost connection, then gives up after the limit", async () => {
  const lost = new ApiError(0, "Cannot reach the server");
  const ok = await pollScan(sequence(lost, lost, scan("done", 100)), 1, { sleep: noWait });
  assert.equal(ok.status, "done");
  await assert.rejects(pollScan(sequence(lost), 1, { sleep: noWait, maxNetworkErrors: 2 }), /Cannot reach/);
});
test("pollScan: other errors (401, 404) are thrown at once", async () => {
  await assert.rejects(pollScan(sequence(new ApiError(401, "not authenticated")), 1, { sleep: noWait }), { status: 401 });
  await assert.rejects(pollScan(sequence(new ApiError(404, "scan not found")), 1, { sleep: noWait }), { status: 404 });
});
test("pollScan: aborting stops it without an error", async () => {
  const controller = new AbortController();
  const result = await pollScan(async () => { controller.abort(); return scan("running", 10); }, 1, { signal: controller.signal, sleep: noWait });
  assert.equal(result, null);
});

// ---- the whole New Scan -> Findings -> Detail flow against the demo-mode fake server ----
class Memory { constructor() { this.m = new Map(); } getItem(k) { return this.m.get(k) ?? null; } setItem(k, v) { this.m.set(k, String(v)); } removeItem(k) { this.m.delete(k); } }
const zip = (name) => { const f = new FormData(); f.append("file", new Blob(["PK"]), name); return f; };

async function loggedIn() {
  const api = createApi({ baseUrl: "http://api", storage: new Memory(), fetchImpl: createMockFetch({ seed: true }) });
  await api.login("demo@example.com", "correct horse");
  const [project] = await api.listProjects();
  return { api, project };
}

test("flow: upload, poll to done, list findings with filters, open one", async () => {
  const { api, project } = await loggedIn();
  const created = await api.uploadScan(project.id, new File(["PK"], "app.zip"));
  assert.equal(created.status, "queued");
  const done = await pollScan(api.getScan, created.id, { sleep: noWait });
  assert.equal(done.status, "done");
  const all = await api.listFindings(created.id);
  assert.equal(all.total, 5);
  assert.deepEqual((await api.listFindings(created.id, { severity: "Critical" })).items.map((f) => f.id), [1]);
  assert.equal((await api.listFindings(created.id, { file: "AUTH/" })).total, 2);
  const detail = await api.getFinding(1);
  assert.equal(detail.context.highlight_line, 12);
  assert.equal(detail.chain[0].kind, "source");
});
test("flow: a ZIP named *fail* ends as failed with a clear error", async () => {
  const { api, project } = await loggedIn();
  const created = await api.uploadScan(project.id, new File(["PK"], "will-fail.zip"));
  const end = await pollScan(api.getScan, created.id, { sleep: noWait });
  assert.equal(end.status, "failed");
  assert.match(end.error, /could not read/);
});
test("flow: a non-zip upload is a 400 and an unknown scan or finding is a 404", async () => {
  const { api, project } = await loggedIn();
  await assert.rejects(api.uploadScan(project.id, new File(["x"], "notes.txt")), { status: 400 });
  await assert.rejects(api.getScan(999), { status: 404 });
  await assert.rejects(api.getFinding(999), { status: 404 });
});
test("flow: the upload sends multipart without a JSON Content-Type", async () => {
  const seen = [];
  const mock = createMockFetch({ seed: true });
  const api = createApi({ baseUrl: "http://api", storage: new Memory(), fetchImpl: async (u, i) => { seen.push(i); return mock(u, i); } });
  await api.login("demo@example.com", "correct horse");
  const [project] = await api.listProjects();
  await api.uploadScan(project.id, new File(["PK"], "a.zip"));
  const upload = seen.find((i) => i.method === "POST" && i.body instanceof FormData);
  assert.ok(upload);
  assert.equal(upload.headers["Content-Type"], undefined);
});
test("flow: a 401 while polling reaches onUnauthorized", async () => {
  let called = 0;
  const storage = Object.assign(new Memory(), { getItem: () => "mock-token-999" });   // a token the fake server does not know
  const api = createApi({ baseUrl: "http://api", storage, fetchImpl: createMockFetch({ seed: true }), onUnauthorized: () => { called += 1; } });
  await assert.rejects(pollScan(api.getScan, 1, { sleep: noWait }), { status: 401 });
  assert.equal(called, 1);
});
