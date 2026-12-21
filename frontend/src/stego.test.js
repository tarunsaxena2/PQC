// Run with: npm test
import assert from "node:assert/strict";
import { test } from "node:test";

import { ApiError, createApi } from "./api.js";
import { createMockFetch } from "./mock.js";
import { barChart, fmtBytes, fmtMs, fmtNum, fmtPercent, forgetHide, groupRows, hideFile, lastHide, lineChart, modeAllowed, niceTicks, rememberHide, shortHex, stageBars, verdictTone } from "./stego.js";

class MemoryStorage {
  constructor() { this.map = new Map(); }
  getItem(k) { return this.map.has(k) ? this.map.get(k) : null; }
  setItem(k, v) { this.map.set(k, String(v)); }
  removeItem(k) { this.map.delete(k); }
}

test("fmtNum: the server's NaN is null and infinity is a word; integers get separators", () => {
  assert.equal(fmtNum(null), "not available");
  assert.equal(fmtNum("infinite"), "infinite (identical)");
  assert.equal(fmtNum(882000), "882,000");
  assert.equal(fmtNum(84.51190718), "84.51");
  assert.equal(fmtNum(0.9999985, 8), "0.99999850", "SSIM and CC are shown with 8 decimals");
  assert.equal(fmtNum(0.000123), "0.000123");
  assert.equal(fmtNum(0), "0");
});

test("small formatters", () => {
  assert.equal(fmtBytes(500), "500 B");
  assert.equal(fmtBytes(2048), "2.0 KB");
  assert.equal(fmtBytes(3 * 1024 * 1024), "3.00 MB");
  assert.equal(fmtMs(12.345), "12.35 ms");
  assert.equal(fmtMs(250.4), "250 ms");
  assert.equal(fmtPercent(0.0155), "1.55 %");
  assert.equal(shortHex("abcdef0123456789abcdef", 8), "abcdef01...");
  assert.equal(verdictTone("PASS"), "emerald");
  assert.equal(verdictTone("PARTLY"), "amber");
  assert.equal(verdictTone("???"), "slate");
});

test("modeAllowed: hybrid-x25519 exists only for ML-KEM-768", () => {
  assert.equal(modeAllowed(768, "hybrid-x25519"), true);
  assert.equal(modeAllowed(512, "hybrid-x25519"), false);
  assert.equal(modeAllowed(1024, "pqc"), true);
});

test("stageBars: shares add up and the slowest stage is the full bar", () => {
  const { total, rows } = stageBars({ a: 10, b: 30, c: 60, skipped: null });
  assert.equal(total, 100);
  assert.equal(rows.length, 3);
  assert.equal(rows[2].pct, 100);
  assert.equal(rows[0].pct, 17);
  assert.ok(Math.abs(rows.reduce((n, r) => n + r.share, 0) - 1) < 1e-9);
  assert.deepEqual(stageBars(undefined).rows, []);
});

test("the last hide is remembered until it expires, and holds no secret", () => {
  const store = new MemoryStorage();
  const run = { run_id: "abc", files: [{ name: "stego.wav", url: "/u" }, { name: "receiver.dk.enc", url: "/d" }], settings: { level: 768 }, expires_in_minutes: 30, passphrase: "never kept" };
  rememberHide(store, run, 1000);
  const back = lastHide(store, 2000);
  assert.equal(back.run_id, "abc");
  assert.equal(hideFile(back, "stego.wav").url, "/u");
  assert.equal(hideFile(back, "qkd_sim.key"), null);
  assert.ok(!JSON.stringify(back).includes("never kept"));
  assert.equal(lastHide(store, 1000 + 31 * 60000), null, "expired");
  assert.equal(lastHide(store, 2000), null, "and removed");
  rememberHide(store, run, 1000);
  forgetHide(store);
  assert.equal(lastHide(store, 2000), null);
  assert.equal(lastHide({ getItem() { throw new Error("blocked"); } }, 1), null);
});

test("niceTicks: round steps that cover the range", () => {
  assert.deepEqual(niceTicks(0, 100, 5), [0, 25, 50, 75, 100]);
  const t = niceTicks(0, 97, 5);
  assert.ok(t[0] === 0 && t[t.length - 1] <= 97 && t.length >= 4);
  assert.deepEqual(niceTicks(5, 5), [5]);
  assert.deepEqual(niceTicks(NaN, 1), []);
});

test("lineChart: a null breaks the line, higher values are drawn higher, no data gives null", () => {
  assert.equal(lineChart([{ name: "a", color: "#000", x: [], y: [] }]), null);
  const c = lineChart([{ name: "a", color: "#000", x: [0, 1, 2, 3], y: [0, 10, null, 20] }], { yMin: 0, yMax: 20 });
  assert.equal((c.paths[0].d.match(/M/g) || []).length, 2, "the gap starts a second piece");
  assert.ok(c.py(20) < c.py(0));
  assert.ok(c.px(3) > c.px(0));
  assert.ok(c.xTicks.length >= 3 && c.yTicks.length >= 3);
  const flat = lineChart([{ name: "a", color: "#000", x: [0, 1], y: [5, 5] }]);
  assert.ok(flat && flat.paths[0].d.startsWith("M"), "a flat line does not divide by zero");
});

test("barChart: heights follow the counts, two series sit side by side", () => {
  assert.equal(barChart([], []), null);
  const c = barChart([-1, 0, 1], [{ name: "a", color: "#111", y: [1, 4, 2] }, { name: "b", color: "#222", y: [0, 2, 1] }]);
  assert.equal(c.bars.length, 6);
  const a = c.bars.filter((b) => b.name === "a");
  assert.ok(a[1].h > a[0].h && a[1].h > a[2].h);
  assert.ok(c.bars.find((b) => b.name === "b").x > c.bars.find((b) => b.name === "a").x);
});

test("barChart scales shares between 0 and 1 to their own maximum, not to 1", () => {
  const c = barChart([0, 1], [{ name: "share", color: "#111", y: [0.1, 0.2] }]);
  const tallest = Math.max(...c.bars.map((b) => b.h));
  assert.ok(tallest > 150, "the tallest bar fills the chart");
  assert.ok(c.yTicks[c.yTicks.length - 1].v <= 0.25);
});

test("groupRows keeps the first-seen order of the groups", () => {
  const g = groupRows([{ group: "File", name: "a" }, { group: "Error", name: "b" }, { group: "File", name: "c" }]);
  assert.deepEqual(g.map((x) => x.group), ["File", "Error"]);
  assert.deepEqual(g[0].rows.map((r) => r.name), ["a", "c"]);
  assert.deepEqual(groupRows(undefined), []);
});

test("api: an error keeps the server's whole answer, and the demo mode says the Stego Lab needs the real backend", async () => {
  const body = { detail: "Decryption failed: wrong key", trace: { header: { level: 768 } } };
  const api = createApi({ baseUrl: "http://api", storage: new MemoryStorage(), fetchImpl: async () => ({ ok: false, status: 400, json: async () => body }) });
  await assert.rejects(() => api.stegoDecrypt(new FormData()), (err) => err instanceof ApiError && err.status === 400 && err.payload.trace.header.level === 768 && err.message === body.detail);
  const demo = createApi({ baseUrl: "http://api", storage: new MemoryStorage(), fetchImpl: createMockFetch({ seed: true }) });
  await demo.login("demo@example.com", "correct horse");
  await assert.rejects(() => demo.stegoOverview(), (err) => err.status === 503 && /real backend/.test(err.message));
  await assert.rejects(() => demo.fetchBlob("/stego/demo-secret.wav"), (err) => err.status === 503);
  assert.equal((await demo.getDashboard()).stego.runs, 0);
});
