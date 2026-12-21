// dashboard.js - plain helpers for the Dashboard page and the page shell (sidebar and banner). No React, so `node --test` can check them.

export const LEVEL_COLOR = { Critical: "#f43f5e", High: "#f97316", Medium: "#eab308", Low: "#10b981" };
export const LEVELS = ["Critical", "High", "Medium", "Low"];

// The page banner and the sidebar: which section a URL belongs to. First match wins.
const PAGES = [
  [/^\/$/, { key: "home", icon: "🏠", title: "Dashboard", sub: "Your projects at a glance", from: "#4f46e5", to: "#ec4899" }],
  [/^\/projects\/?$/, { key: "projects", icon: "📁", title: "Projects", sub: "Everything you have uploaded", from: "#0891b2", to: "#4f46e5" }],
  [/^\/projects\/\d+\/scan\/?$/, { key: "projects", icon: "📤", title: "New scan", sub: "Upload a ZIP and read the findings", from: "#7c3aed", to: "#06b6d4" }],
  [/^\/projects\/\d+\/history\/?$/, { key: "projects", icon: "📈", title: "History", sub: "How the risk score changed", from: "#10b981", to: "#4f46e5" }],
  [/^\/scans\/\d+\/findings\/?$/, { key: "scan", icon: "🔍", title: "Findings", sub: "Every weak or quantum-vulnerable use", from: "#ec4899", to: "#f59e0b" }],
  [/^\/findings\/\d+\/?$/, { key: "scan", icon: "🧬", title: "Finding detail", sub: "Where the key is made and used", from: "#f43f5e", to: "#7c3aed" }],
  [/^\/scans\/\d+\/migrate\/?$/, { key: "scan", icon: "🛠️", title: "Migrate", sub: "Preview, apply, test, roll back", from: "#06b6d4", to: "#10b981" }],
  [/^\/scans\/\d+\/roadmap\/?$/, { key: "scan", icon: "🗺️", title: "Roadmap", sub: "What to migrate first", from: "#f59e0b", to: "#ec4899" }],
  [/^\/scans\/\d+\/reports\/?$/, { key: "scan", icon: "📋", title: "Reports", sub: "CBOM and PDF", from: "#4f46e5", to: "#06b6d4" }],
  [/^\/stego\/?$/, { key: "stego", icon: "🎧", title: "Stego Lab", sub: "Hide data in audio with ML-KEM keys", from: "#7c3aed", to: "#06b6d4" }],
  [/^\/stego\/hide\/?$/, { key: "stego", icon: "📤", title: "Hide in audio", sub: "Encrypt with ML-KEM keys and place it in a WAV", from: "#ec4899", to: "#7c3aed" }],
  [/^\/stego\/decrypt\/?$/, { key: "stego", icon: "🔓", title: "Decrypt and measure", sub: "Get the message back and measure everything", from: "#4f46e5", to: "#06b6d4" }],
  [/^\/stego\/compare\/?$/, { key: "stego", icon: "📊", title: "Compare 3 audios", sub: "Cover, stego and the recovered hidden audio", from: "#10b981", to: "#4f46e5" }],
  [/^\/mlkem\/?$/, { key: "mlkem", icon: "🔑", title: "ML-KEM demo", sub: "Educational, not production", from: "#7c3aed", to: "#ec4899" }],
];
const FALLBACK = { key: "home", icon: "🛡️", title: "PQC Advisor", sub: "", from: "#4f46e5", to: "#ec4899" };

export const pageMeta = (pathname) => (PAGES.find(([re]) => re.test(pathname)) || [null, FALLBACK])[1];

// "/scans/12/roadmap" -> 12: the scan the person is working on, so the sidebar can offer its pages.
export function scanIdFromPath(pathname) {
  const m = /^\/scans\/(\d+)\//.exec(pathname);
  return m ? Number(m[1]) : null;
}

export const clockText = (date) =>
  `${date.toLocaleDateString("en-GB", { weekday: "short", day: "numeric", month: "short" })} · ${date.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}`;

export const shortDate = (iso) => {
  const d = new Date(iso.endsWith("Z") || iso.includes("+") ? iso : `${iso}Z`);   // the API sends UTC without a zone
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleDateString("en-GB", { day: "numeric", month: "short" });
};

// The word on a project card: what the newest scan says.
export function projectState(project) {
  const scan = project.latest_scan;
  if (!scan) return { label: "No scans", color: "#94a3b8" };
  if (scan.status === "failed") return { label: "Failed", color: "#94a3b8" };
  if (scan.status !== "done") return { label: scan.status === "running" ? "Scanning" : "Queued", color: "#06b6d4" };
  if (!project.worst) return { label: "Clean", color: LEVEL_COLOR.Low };
  return { label: project.worst, color: LEVEL_COLOR[project.worst] };
}

// A line through the risk score of each finished scan. The scale is always 0 to 100, so a chart cannot exaggerate a small change.
export function trend(history, { W = 760, H = 250, P = 34 } = {}) {
  const rows = (history || []).filter((h) => typeof h.risk_score === "number");
  if (!rows.length) return null;
  const x = (i) => (rows.length === 1 ? (P + W - 8) / 2 : P + (i * (W - P - 8)) / (rows.length - 1));
  const y = (v) => H - 24 - (Math.max(0, Math.min(100, v)) / 100) * (H - 40);
  const dots = rows.map((r, i) => ({ id: r.id, risk: r.risk_score, date: r.created_at, x: +x(i).toFixed(1), y: +y(r.risk_score).toFixed(1) }));
  return {
    W, H, P, dots, points: dots.map((d) => `${d.x},${d.y}`).join(" "),
    ticks: [0, 25, 50, 75, 100].map((v) => ({ y: +y(v).toFixed(1), label: String(v) })),
    first: rows[0].created_at, last: rows[rows.length - 1].created_at,
    change: rows.length > 1 ? +(rows[rows.length - 1].risk_score - rows[0].risk_score).toFixed(1) : null,
  };
}

export function sparkline(history, { W = 200, H = 40 } = {}) {
  const rows = (history || []).filter((h) => typeof h.risk_score === "number");
  if (rows.length < 2) return "";
  return rows.map((r, i) => `${((i * W) / (rows.length - 1)).toFixed(1)},${(H - 3 - (Math.max(0, Math.min(100, r.risk_score)) / 100) * (H - 6)).toFixed(1)}`).join(" ");
}

// Horizontal bars for "findings per algorithm": the widest bar is 100%.
export function barRows(counts, limit = 7) {
  const entries = Object.entries(counts || {}).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, limit);
  const max = Math.max(1, ...entries.map((e) => e[1]));
  return entries.map(([label, value]) => ({ label, value, pct: Math.round((value / max) * 100) }));
}

// One stacked bar for the severity mix, in the order Critical to Low. Levels with none are left out.
export function severitySegments(counts) {
  const total = LEVELS.reduce((n, lv) => n + ((counts && counts[lv]) || 0), 0);
  if (!total) return [];
  return LEVELS.filter((lv) => counts[lv]).map((lv) => ({ level: lv, value: counts[lv], pct: +((counts[lv] / total) * 100).toFixed(1), color: LEVEL_COLOR[lv] }));
}

// The project the page opens on: the first one that has a finished scan with findings, else the first one.
export const defaultSelection = (projects) => {
  const pick = (projects || []).find((p) => p.worst) || (projects || []).find((p) => p.latest_done) || (projects || [])[0];
  return pick ? pick.id : null;
};
