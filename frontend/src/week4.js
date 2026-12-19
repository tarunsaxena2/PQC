// week4.js - plain helpers for the Roadmap, Reports and ML-KEM demo pages. No React, so `node --test` can check them.

export const PHASE_STYLE = {
  0: "border-red-300 bg-red-50 text-red-900",
  1: "border-orange-300 bg-orange-50 text-orange-900",
  2: "border-yellow-300 bg-yellow-50 text-yellow-900",
  3: "border-slate-300 bg-slate-50 text-slate-800",
};
export const phaseStyle = (phase) => PHASE_STYLE[phase] || PHASE_STYLE[3];

// Mosca's inequality as the page shows it: X + Y against Z, with the bar lengths as percentages of the larger side.
export function moscaBars(mosca) {
  const left = (mosca.shelf_life || 0) + (mosca.migration || 0);
  const right = mosca.crqc || 0;
  const scale = Math.max(left, right, 1);
  return { left, right, leftPct: Math.round((left / scale) * 100), rightPct: Math.round((right / scale) * 100), atRisk: left > right };
}

// "2024-08-13" -> "13 Aug 2024". A missing date is shown as "date to be checked", never guessed.
export function formatNistDate(value) {
  if (!value) return "date to be checked";
  const date = new Date(`${value}T00:00:00Z`);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
}

export const unverifiedCount = (timeline) => (timeline || []).filter((e) => !e.verified).length;

// Only the assumptions the person changed are sent; empty or out-of-range fields are dropped.
const LIMITS = { sensitivity: [0, 1], shelf_life_years: [0, 100], migration_years: [0, 100], years_to_crqc: [0, 100] };
export function cleanAssumptions(raw) {
  const out = {};
  for (const [key, [lo, hi]] of Object.entries(LIMITS)) {
    const text = raw && raw[key];
    if (text === undefined || text === null || String(text).trim() === "") continue;
    const n = Number(text);
    if (Number.isFinite(n) && n >= lo && n <= hi) out[key] = n;
  }
  return out;
}

// Sizes table for the ML-KEM page: [label, bytes] rows in the order of FIPS 203 Table 3.
export function sizeRows(demo) {
  const s = demo.sizes_bytes;
  return [["Encapsulation key (public)", s.encapsulation_key], ["Decapsulation key (secret)", s.decapsulation_key],
          ["Ciphertext", s.ciphertext], ["Shared secret", s.shared_secret]];
}
export const timingRows = (demo) => [["KeyGen", demo.timings_ms.keygen], ["Encaps", demo.timings_ms.encaps], ["Decaps", demo.timings_ms.decaps]];
export const formatMs = (ms) => (ms >= 100 ? `${Math.round(ms)} ms` : `${ms.toFixed(1)} ms`);
