// migrate.js - plain helpers for the Migrate page and the History page. No React, so `node --test` can check them.

// The three patch levels, as the page labels them.
export const LEVELS = {
  A: { name: "Level A", short: "Safe auto-patch", badge: "bg-emerald-100 text-emerald-800 ring-emerald-300",
       help: "Safe to apply on its own: a name or a number changes in place." },
  B: { name: "Level B", short: "Protocol change", badge: "bg-amber-100 text-amber-900 ring-amber-300",
       help: "Replaces RSA / ECDH key exchange with a hybrid KEM (X25519 + ML-KEM-768). The other side of the connection must change too." },
  C: { name: "Level C", short: "Suggestion only", badge: "bg-slate-100 text-slate-700 ring-slate-300",
       help: "Shown so you can fix it by hand. It is never applied." },
};
export const levelInfo = (level) => LEVELS[level] || LEVELS.C;

// Level A is ticked by default; B needs a conscious choice; C cannot be ticked.
export const defaultSelection = (items) => new Set(items.filter((i) => i.applicable && i.default_selected).map((i) => i.id));

export function toggleSelection(selected, item) {
  const next = new Set(selected);
  if (!item.applicable) return next; // a suggestion cannot be ticked
  if (next.has(item.id)) next.delete(item.id);
  else next.add(item.id);
  return next;
}

export const selectedItems = (items, selected) => items.filter((i) => i.applicable && selected.has(i.id));
export const hasLevel = (items, selected, level) => selectedItems(items, selected).some((i) => i.level === level);
export const applyLabel = (count) => (count === 0 ? "Choose a patch to apply" : `Apply ${count} patch${count === 1 ? "" : "es"}`);

// ---- migration progress ----
export const TERMINAL = ["done", "rolled_back", "failed"];
export const isMigrationFinished = (m) => Boolean(m) && TERMINAL.includes(m.status);

const STEPS = [
  ["applying", "Applying patches to a copy"],
  ["testing", "Running your tests"],
  ["rescanning", "Scanning the patched code"],
  ["done", "Done"],
];
// [{ key, label, state: "done" | "active" | "todo" }] for the progress list. A rolled-back or failed run stops where it was.
export function migrationSteps(migration, runTests = true) {
  const order = STEPS.map(([key]) => key);
  const status = migration ? migration.status : "queued";
  const at = status === "queued" ? -1 : order.indexOf(status);
  const stoppedAt = status === "rolled_back" ? order.indexOf("testing") : status === "failed" ? Math.max(order.indexOf("applying"), 0) : at;
  return STEPS.filter(([key]) => runTests || key !== "testing").map(([key, label]) => {
    const i = order.indexOf(key);
    if (status === "done") return { key, label, state: "done" };
    if (status === "rolled_back" || status === "failed") return { key, label, state: i < stoppedAt ? "done" : i === stoppedAt ? "active" : "todo" };
    return { key, label, state: i < at ? "done" : i === at ? "active" : "todo" };
  });
}

// "fell" / "same" / "rose" with the numbers, for the before/after cards.
export function riskChange(before, after) {
  if (typeof before !== "number" || typeof after !== "number") return { known: false, text: "The risk score after the patch is not available." };
  const delta = Math.round((after - before) * 10) / 10;
  if (delta < 0) return { known: true, direction: "fell", delta, text: `The risk score fell by ${Math.abs(delta)} points (${before} to ${after}).` };
  if (delta > 0) return { known: true, direction: "rose", delta, text: `The risk score rose by ${delta} points (${before} to ${after}). Check the new findings.` };
  return { known: true, direction: "same", delta, text: `The risk score did not change (${before}).` };
}

export function resultHeadline(migration) {
  if (!migration) return { tone: "neutral", text: "" };
  if (migration.status === "done") return { tone: "good", text: "The patched copy is ready." };
  if (migration.status === "rolled_back") return { tone: "bad", text: "Rolled back: the patch broke your tests." };
  if (migration.status === "failed") return { tone: "bad", text: "The migration did not finish." };
  return { tone: "neutral", text: "Working..." };
}

// Save a Blob as a file (browser only).
export function saveBlob(blob, filename, doc = globalThis.document, urlApi = globalThis.URL) {
  const url = urlApi.createObjectURL(blob);
  const a = doc.createElement("a");
  a.href = url;
  a.download = filename;
  doc.body.appendChild(a);
  a.click();
  a.remove();
  urlApi.revokeObjectURL(url);
}

// ---- History chart ----
// Scans with a score become points of a 0-100 line chart. Returns the SVG numbers so the page only draws them.
export function chartPoints(scans, { width = 640, height = 220, pad = 36 } = {}) {
  const scored = scans.filter((s) => typeof s.risk_score === "number");
  const innerW = width - pad * 2;
  const innerH = height - pad * 2;
  const x = (i) => (scored.length <= 1 ? pad + innerW / 2 : pad + (innerW * i) / (scored.length - 1));
  const y = (value) => pad + innerH * (1 - Math.min(100, Math.max(0, value)) / 100);
  const points = scored.map((scan, i) => ({ x: Math.round(x(i) * 10) / 10, y: Math.round(y(scan.risk_score) * 10) / 10, scan }));
  return {
    points,
    path: points.map((p, i) => `${i === 0 ? "M" : "L"}${p.x},${p.y}`).join(" "),
    ticks: [0, 25, 50, 75, 100].map((value) => ({ value, y: Math.round(y(value) * 10) / 10 })),
    width, height, pad,
  };
}

// Rows for the table under the chart: the change against the scan before it.
export function historyRows(scans) {
  let previous = null;
  return scans.map((scan) => {
    const delta = previous !== null && typeof scan.risk_score === "number" ? Math.round((scan.risk_score - previous) * 10) / 10 : null;
    if (typeof scan.risk_score === "number") previous = scan.risk_score;
    return { ...scan, delta };
  });
}
