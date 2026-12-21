// stego.js - plain helpers for the Stego Lab pages: number formats, option rules, the last hide, and chart geometry. No React.

export const LEVELS = [512, 768, 1024];
export const MODE_LABELS = {
  pqc: "ML-KEM only",
  "hybrid-x25519": "Hybrid: X25519 + ML-KEM (ML-KEM-768 only)",
  "hybrid-qkdsim": "Hybrid: ML-KEM + simulated QKD (a BB84 simulation, not quantum security)",
};
export const MODES = Object.keys(MODE_LABELS);
export const modeAllowed = (level, mode) => !(mode === "hybrid-x25519" && Number(level) !== 768);

// Numbers from the server: NaN is null, infinity is the word "infinite".
export function fmtNum(v, digits = 2) {
  if (v === null || v === undefined) return "not available";
  if (v === "infinite") return "infinite (identical)";
  if (v === "-infinite") return "-infinite";
  if (typeof v === "string") return v;
  if (Number.isInteger(v)) return v.toLocaleString("en-GB");
  const a = Math.abs(v);
  if (a !== 0 && a < 0.01) return v.toPrecision(3);
  return v.toFixed(a < 10 ? Math.max(digits, 4) : digits);
}
export const fmtBytes = (n) => (n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1024 / 1024).toFixed(2)} MB`);
export const fmtMs = (ms) => (ms === null || ms === undefined ? "n/a" : ms >= 100 ? `${Math.round(ms)} ms` : `${ms.toFixed(2)} ms`);
export const fmtPercent = (v) => (v === null || v === undefined ? "n/a" : `${(v * 100).toFixed(2)} %`);
export const shortHex = (hex, n = 16) => (hex && hex.length > n ? `${hex.slice(0, n)}...` : hex || "");

export const VERDICT_TONE = { PASS: "emerald", PARTLY: "amber", FAIL: "rose" };
export const verdictTone = (v) => VERDICT_TONE[v] || "slate";

// The sum of the stages, and each stage's share, for the "time of each stage" bars.
export function stageBars(times) {
  const rows = Object.entries(times || {}).filter(([, v]) => typeof v === "number");
  const total = rows.reduce((n, [, v]) => n + v, 0);
  const max = Math.max(1e-9, ...rows.map(([, v]) => v));
  return { total, rows: rows.map(([label, ms]) => ({ label, ms, pct: Math.round((ms / max) * 100), share: total ? ms / total : 0 })) };
}

// ---- the last hide: kept in sessionStorage so the Decrypt and Compare pages can offer "use my last hide". No secret is kept here:
// the run id and the names of the files the server holds for a few minutes.
const KEY = "pqc_stego_last_hide";
export function rememberHide(storage, run, now = Date.now()) {
  try {
    storage.setItem(KEY, JSON.stringify({ run_id: run.run_id, files: run.files, settings: run.settings, expiresAt: now + run.expires_in_minutes * 60000 }));
  } catch { /* not remembered */ }
}
export function lastHide(storage, now = Date.now()) {
  try {
    const item = JSON.parse(storage.getItem(KEY) || "null");
    if (item && item.run_id && item.expiresAt > now) return item;
    if (item) storage.removeItem(KEY);
  } catch { /* nothing remembered */ }
  return null;
}
export const forgetHide = (storage) => { try { storage.removeItem(KEY); } catch { /* nothing to remove */ } };
export const hideFile = (hide, name) => (hide && hide.files.find((f) => f.name === name)) || null;

// ---- chart geometry (SVG), shared by every chart of the Stego Lab ----
export function niceTicks(min, max, count = 5) {
  if (!Number.isFinite(min) || !Number.isFinite(max)) return [];
  if (min === max) return [min];
  const raw = (max - min) / Math.max(1, count - 1);
  const pow = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * pow).find((s) => s >= raw) || raw;
  const out = [];
  for (let v = Math.ceil(min / step) * step; v <= max + step * 1e-9; v += step) out.push(+v.toPrecision(12));
  return out;
}

// series: [{name, color, x:[], y:[], dash?}]. A null y breaks the line. Returns paths and ticks in pixel coordinates.
export function lineChart(series, { w = 760, h = 260, pad = { l: 52, r: 14, t: 12, b: 34 }, yMin, yMax, xMin, xMax } = {}) {
  const xs = series.flatMap((s) => s.x).filter(Number.isFinite);
  const ys = series.flatMap((s) => s.y).filter((v) => Number.isFinite(v));
  if (!xs.length || !ys.length) return null;
  const x0 = xMin ?? Math.min(...xs), x1 = xMax ?? Math.max(...xs);
  let y0 = yMin ?? Math.min(...ys), y1 = yMax ?? Math.max(...ys);
  if (y0 === y1) { y0 -= 1; y1 += 1; }
  const px = (v) => pad.l + ((v - x0) / (x1 - x0 || 1)) * (w - pad.l - pad.r);
  const py = (v) => h - pad.b - ((v - y0) / (y1 - y0)) * (h - pad.t - pad.b);
  const paths = series.map((s) => {
    let d = "", pen = false;
    s.x.forEach((xv, i) => {
      const yv = s.y[i];
      if (!Number.isFinite(xv) || !Number.isFinite(yv)) { pen = false; return; }
      d += `${pen ? "L" : "M"}${px(xv).toFixed(1)},${py(yv).toFixed(1)}`;
      pen = true;
    });
    return { name: s.name, color: s.color, dash: s.dash, d };
  });
  return {
    w, h, pad, paths, px, py,
    xTicks: niceTicks(x0, x1, 6).map((v) => ({ v, x: +px(v).toFixed(1) })),
    yTicks: niceTicks(y0, y1, 5).map((v) => ({ v, y: +py(v).toFixed(1) })),
  };
}

// Vertical bars for a histogram: values on x, counts on y. Several series can share the same x values.
export function barChart(x, seriesList, { w = 760, h = 240, pad = { l: 52, r: 14, t: 12, b: 34 } } = {}) {
  if (!x.length) return null;
  const top = Math.max(...seriesList.flatMap((s) => s.y));
  const max = top > 0 ? top : 1;                       // shares (0 to 1) and counts both scale to their own maximum
  const slot = (w - pad.l - pad.r) / x.length;
  const bw = (slot * 0.84) / seriesList.length;
  const bars = [];
  seriesList.forEach((s, si) => s.y.forEach((v, i) => {
    const height = (v / max) * (h - pad.t - pad.b);
    bars.push({ x: +(pad.l + i * slot + slot * 0.08 + si * bw).toFixed(1), y: +(h - pad.b - height).toFixed(1), w: +bw.toFixed(1), h: +height.toFixed(1), color: s.color, name: s.name, value: v, at: x[i] });
  }));
  return { w, h, pad, bars, yTicks: niceTicks(0, max, 5).map((v) => ({ v, y: +(h - pad.b - (v / max) * (h - pad.t - pad.b)).toFixed(1) })),
    xLabels: x.map((v, i) => ({ v, x: +(pad.l + i * slot + slot / 2).toFixed(1) })).filter((_, i, a) => a.length <= 14 || i % Math.ceil(a.length / 14) === 0) };
}

// A group of rows from the compare tables: {group: [rows]} in first-seen order.
export function groupRows(rows) {
  const order = [];
  const by = {};
  for (const r of rows || []) {
    if (!by[r.group]) { by[r.group] = []; order.push(r.group); }
    by[r.group].push(r);
  }
  return order.map((g) => ({ group: g, rows: by[g] }));
}

// The text on a message the person gets back.
export const messageTitle = (m) => (m.kind === "text" ? "Hidden message" : m.kind === "image" ? "Hidden image" : "Hidden file");
