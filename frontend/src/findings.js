// findings.js - plain helpers for the Findings table and the New Scan page. No React, so `node --test` can check them.

export const SEVERITIES = ["Critical", "High", "Medium", "Low"];
const SEVERITY_RANK = { Critical: 4, High: 3, Medium: 2, Low: 1 };

// Colour of the risk badge. Tailwind needs the full class names written out, so they are listed here.
const BADGE = {
  Critical: "bg-red-100 text-red-800 ring-red-300",
  High: "bg-orange-100 text-orange-800 ring-orange-300",
  Medium: "bg-yellow-100 text-yellow-800 ring-yellow-300",
  Low: "bg-green-100 text-green-800 ring-green-300",
};
export const badgeClasses = (severity) => BADGE[severity] || "bg-slate-100 text-slate-700 ring-slate-300";

// Column -> how to compare two findings. Text columns ignore case; ties fall back to file then line so the order is stable.
const KEYS = {
  file: (f) => f.file.toLowerCase(),
  line: (f) => f.line,
  algo: (f) => (f.algo || "").toLowerCase(),
  risk: (f) => f.risk,
  severity: (f) => SEVERITY_RANK[f.severity] || 0,
  hndl_flag: (f) => (f.hndl_flag ? 1 : 0),
  rule_id: (f) => (f.rule_id || "").toLowerCase(),
};
export const SORTABLE = Object.keys(KEYS);

export function sortFindings(items, key = "risk", direction = "desc") {
  const pick = KEYS[key] || KEYS.risk;
  const sign = direction === "asc" ? 1 : -1;
  return [...items].sort((a, b) => {
    const x = pick(a);
    const y = pick(b);
    if (x < y) return -sign;
    if (x > y) return sign;
    return a.file.localeCompare(b.file) || a.line - b.line;
  });
}

// severity: "" or one of SEVERITIES. file: substring of the path, any case. hndlOnly: only harvest-now-decrypt-later findings.
export function filterFindings(items, { severity = "", file = "", hndlOnly = false } = {}) {
  const needle = file.trim().toLowerCase();
  return items.filter(
    (f) =>
      (!severity || f.severity === severity) &&
      (!needle || f.file.toLowerCase().includes(needle)) &&
      (!hndlOnly || f.hndl_flag),
  );
}

export function countBySeverity(items) {
  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const f of items) if (f.severity in counts) counts[f.severity] += 1;
  return counts;
}

// ---- New Scan page ----
export const MAX_ZIP_MB = 50; // the server's default limit (PQC_MAX_UPLOAD_MB)

// A message for a file that the server would refuse anyway, or "" when the file is fine to send.
export function zipProblem(file, maxMb = MAX_ZIP_MB) {
  if (!file) return "Choose a ZIP file first.";
  if (!/\.zip$/i.test(file.name || "")) return "That is not a .zip file. Zip the project folder and try again.";
  if (!file.size) return "The file is empty.";
  if (file.size > maxMb * 1024 * 1024) return `The ZIP is larger than ${maxMb} MB.`;
  return "";
}

export const isFinished = (scan) => Boolean(scan) && (scan.status === "done" || scan.status === "failed");

export function statusLabel(scan) {
  if (!scan) return "";
  if (scan.status === "queued") return "Waiting to start...";
  if (scan.status === "running") return `Scanning... ${scan.progress}%`;
  if (scan.status === "done") return `Done: ${scan.total_findings ?? 0} findings`;
  return "Scan failed";
}
