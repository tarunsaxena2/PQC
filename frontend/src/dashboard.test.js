// Run with: npm test
import assert from "node:assert/strict";
import { test } from "node:test";

import { createApi } from "./api.js";
import { barRows, clockText, defaultSelection, pageMeta, projectState, scanIdFromPath, severitySegments, shortDate, sparkline, trend } from "./dashboard.js";
import { createMockFetch } from "./mock.js";

class MemoryStorage {
  constructor() { this.map = new Map(); }
  getItem(k) { return this.map.has(k) ? this.map.get(k) : null; }
  setItem(k, v) { this.map.set(k, String(v)); }
  removeItem(k) { this.map.delete(k); }
}

test("pageMeta: every page of the app has its own banner, and an unknown URL falls back", () => {
  assert.equal(pageMeta("/").title, "Dashboard");
  assert.equal(pageMeta("/projects").title, "Projects");
  assert.equal(pageMeta("/projects/3/scan").title, "New scan");
  assert.equal(pageMeta("/projects/3/history").title, "History");
  assert.equal(pageMeta("/scans/5/findings").title, "Findings");
  assert.equal(pageMeta("/findings/9").title, "Finding detail");
  assert.equal(pageMeta("/scans/5/migrate").title, "Migrate");
  assert.equal(pageMeta("/scans/5/roadmap").title, "Roadmap");
  assert.equal(pageMeta("/scans/5/reports").title, "Reports");
  assert.equal(pageMeta("/mlkem").title, "ML-KEM demo");
  assert.equal(pageMeta("/stego").title, "Stego Lab");
  assert.equal(pageMeta("/stego/hide").title, "Hide in audio");
  assert.equal(pageMeta("/stego/decrypt").title, "Decrypt and measure");
  assert.equal(pageMeta("/stego/compare").title, "Compare 3 audios");
  assert.equal(pageMeta("/nowhere/at/all").title, "PQC Advisor");
});

test("scanIdFromPath: the sidebar offers a scan's pages only while one is open", () => {
  assert.equal(scanIdFromPath("/scans/12/roadmap"), 12);
  assert.equal(scanIdFromPath("/projects"), null);
  assert.equal(scanIdFromPath("/findings/4"), null);
});

test("projectState: the card says what the newest scan says", () => {
  assert.equal(projectState({ latest_scan: null }).label, "No scans");
  assert.equal(projectState({ latest_scan: { status: "running" } }).label, "Scanning");
  assert.equal(projectState({ latest_scan: { status: "queued" } }).label, "Queued");
  assert.equal(projectState({ latest_scan: { status: "failed" } }).label, "Failed");
  assert.equal(projectState({ latest_scan: { status: "done" }, worst: null }).label, "Clean");
  assert.equal(projectState({ latest_scan: { status: "done" }, worst: "High" }).label, "High");
});

test("trend: the scale is always 0-100, a single scan is one centred dot, nothing gives null", () => {
  assert.equal(trend([]), null);
  assert.equal(trend([{ id: 1, risk_score: null }]), null);
  const one = trend([{ id: 1, risk_score: 50, created_at: "2026-12-01T10:00:00" }]);
  assert.equal(one.dots.length, 1);
  assert.equal(one.change, null);
  const two = trend([{ id: 1, risk_score: 80, created_at: "a" }, { id: 2, risk_score: 20, created_at: "b" }]);
  assert.equal(two.change, -60);
  assert.ok(two.dots[0].y < two.dots[1].y, "a lower score is drawn lower on the chart");
  assert.equal(two.ticks[0].label, "0");
  assert.equal(two.ticks[4].label, "100");
  const clamped = trend([{ id: 1, risk_score: 250, created_at: "a" }]);
  assert.equal(clamped.dots[0].y, clamped.ticks[4].y);
});

test("sparkline needs two points", () => {
  assert.equal(sparkline([{ risk_score: 10 }]), "");
  assert.equal(sparkline([{ risk_score: 10 }, { risk_score: 90 }]).split(" ").length, 2);
});

test("barRows: sorted, capped, and the widest bar is 100%", () => {
  const rows = barRows({ RSA: 4, ECC: 2, SHA: 2, AES: 1 }, 3);
  assert.deepEqual(rows.map((r) => r.label), ["RSA", "ECC", "SHA"]);
  assert.equal(rows[0].pct, 100);
  assert.equal(rows[1].pct, 50);
  assert.deepEqual(barRows({}), []);
});

test("severitySegments: order Critical to Low, empty levels left out, percentages add up", () => {
  const segs = severitySegments({ Critical: 1, High: 0, Medium: 2, Low: 1 });
  assert.deepEqual(segs.map((s) => s.level), ["Critical", "Medium", "Low"]);
  assert.equal(Math.round(segs.reduce((n, s) => n + s.pct, 0)), 100);
  assert.deepEqual(severitySegments({ Critical: 0, High: 0, Medium: 0, Low: 0 }), []);
});

test("defaultSelection prefers a project that has findings", () => {
  assert.equal(defaultSelection([]), null);
  assert.equal(defaultSelection([{ id: 1, worst: null, latest_done: null }, { id: 2, worst: "High", latest_done: {} }]), 2);
  assert.equal(defaultSelection([{ id: 1, worst: null, latest_done: null }, { id: 2, worst: null, latest_done: {} }]), 2);
  assert.equal(defaultSelection([{ id: 7, worst: null, latest_done: null }]), 7);
});

test("dates: the API's UTC timestamps without a zone are read as UTC", () => {
  assert.match(shortDate("2026-12-19T10:00:00"), /19 Dec/);
  assert.equal(shortDate("not a date"), "");
  assert.match(clockText(new Date("2026-12-19T09:05:00")), /19 Dec/);
});

test("api: the mock dashboard has the shape of the real one, and follows an upload", async () => {
  const api = createApi({ baseUrl: "http://api", storage: new MemoryStorage(), fetchImpl: createMockFetch({ seed: true }) });
  await api.login("demo@example.com", "correct horse");
  const before = await api.getDashboard();
  assert.equal(before.totals.projects, 2);
  assert.equal(before.totals.scans, 0);
  assert.deepEqual(Object.keys(before.severity), ["Critical", "High", "Medium", "Low"]);
  const projects = await api.listProjects();
  const form = new FormData();
  const file = new Blob(["x"]);
  form.append("file", file, "p.zip");
  const scan = await api.request("POST", `/projects/${projects[0].id}/scans`, { body: form });
  for (let i = 0; i < 4; i += 1) await api.getScan(scan.id);          // the mock finishes a scan after a few polls
  const after = await api.getDashboard();
  assert.equal(after.totals.scans, 1);
  assert.ok(after.totals.findings > 0);
  const card = after.projects.find((p) => p.id === projects[0].id);
  assert.equal(card.latest_done.id, scan.id);
  assert.ok(card.history.length === 1 && after.top_findings.length > 0);
  assert.equal(after.recent_scans[0].id, scan.id);
});
