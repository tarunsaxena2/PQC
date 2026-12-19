// Run with: npm test
import assert from "node:assert/strict";
import { test } from "node:test";

import { createApi } from "./api.js";
import { createMockFetch } from "./mock.js";
import { cleanAssumptions, formatMs, formatNistDate, moscaBars, phaseStyle, sizeRows, timingRows, unverifiedCount } from "./week4.js";

class MemoryStorage {
  constructor() { this.map = new Map(); }
  getItem(k) { return this.map.has(k) ? this.map.get(k) : null; }
  setItem(k, v) { this.map.set(k, String(v)); }
  removeItem(k) { this.map.delete(k); }
}

async function loggedIn() {
  const api = createApi({ baseUrl: "http://api", storage: new MemoryStorage(), fetchImpl: createMockFetch({ seed: true }) });
  await api.login("demo@example.com", "correct horse");
  const projects = await api.listProjects();
  const file = new Blob(["x"]);
  file.name = "p.zip";
  const form = new FormData();
  form.append("file", file, "p.zip");
  const scan = await api.request("POST", `/projects/${projects[0].id}/scans`, { body: form });
  return { api, scan };
}

test("moscaBars: X + Y longer than Z is at risk, and the bars scale to the larger side", () => {
  const bars = moscaBars({ shelf_life: 10, migration: 3, crqc: 5 });
  assert.equal(bars.left, 13);
  assert.equal(bars.atRisk, true);
  assert.equal(bars.leftPct, 100);
  assert.equal(bars.rightPct, 38);
  assert.equal(moscaBars({ shelf_life: 5, migration: 2, crqc: 15 }).atRisk, false);
});

test("formatNistDate: a missing date says it must be checked instead of guessing", () => {
  assert.equal(formatNistDate("2024-08-13"), "13 Aug 2024");
  assert.equal(formatNistDate(null), "date to be checked");
});

test("unverifiedCount counts the milestones not yet checked against NIST", () => {
  assert.equal(unverifiedCount([{ verified: false }, { verified: true }, {}]), 2);
  assert.equal(unverifiedCount(undefined), 0);
});

test("cleanAssumptions keeps only valid numbers inside the allowed range", () => {
  assert.deepEqual(cleanAssumptions({ sensitivity: "0.8", shelf_life_years: "", migration_years: "abc", years_to_crqc: "150" }), { sensitivity: 0.8 });
  assert.deepEqual(cleanAssumptions({ years_to_crqc: 10 }), { years_to_crqc: 10 });
  assert.deepEqual(cleanAssumptions(null), {});
});

test("phaseStyle falls back to the quiet style for an unknown phase", () => {
  assert.equal(phaseStyle(9), phaseStyle(3));
  assert.notEqual(phaseStyle(0), phaseStyle(3));
});

test("sizes and timings rows follow the order of the ML-KEM page", () => {
  const demo = { sizes_bytes: { encapsulation_key: 1184, decapsulation_key: 2400, ciphertext: 1088, shared_secret: 32 }, timings_ms: { keygen: 12.44, encaps: 150.2, decaps: 9 } };
  assert.deepEqual(sizeRows(demo)[0], ["Encapsulation key (public)", 1184]);
  assert.equal(timingRows(demo).length, 3);
  assert.equal(formatMs(12.44), "12.4 ms");
  assert.equal(formatMs(150.2), "150 ms");
});

test("api: roadmap, report download and ML-KEM demo go through the mock like the real API", async () => {
  const { api, scan } = await loggedIn();
  const roadmap = await api.getRoadmap(scan.id, { years_to_crqc: 10 });
  assert.equal(roadmap.phases.length, 4);
  assert.equal(roadmap.nist_all_verified, false);
  const pdf = await api.downloadReport(scan.id, "pdf");
  assert.match(pdf.filename, /\.pdf$/);
  const cbom = await api.downloadReport(scan.id, "cbom");
  assert.match(cbom.filename, /\.json$/);
  const demo = await api.mlkemDemo("ML-KEM-768");
  assert.equal(demo.sizes_bytes.ciphertext, 1088);
  await assert.rejects(() => api.mlkemDemo("ML-KEM-999"), (err) => err.status === 422);
});
