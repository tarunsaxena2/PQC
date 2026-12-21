import { useEffect, useRef, useState } from "react";

import { useAuth } from "../../auth.jsx";
import { saveBlob } from "../../migrate.js";
import { barChart, lineChart, stageBars, fmtMs } from "../../stego.js";

// Small building blocks shared by the four Stego Lab pages. Same look as the rest of the app: white cards, gradient accents.

const TONES = {
  indigo: ["#4f46e5", "#7c3aed"], cyan: ["#06b6d4", "#3b82f6"], pink: ["#ec4899", "#f43f5e"], amber: ["#f59e0b", "#f97316"],
  emerald: ["#10b981", "#06b6d4"], rose: ["#f43f5e", "#ec4899"], slate: ["#64748b", "#94a3b8"],
};

export function Card({ title, note, children, className = "" }) {
  return (
    <section className={`rounded-2xl border border-slate-200 bg-white p-5 shadow-soft ${className}`}>
      {(title || note) && <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">{title && <h3 className="m-0 text-base font-bold">{title}</h3>}{note && <span className="text-xs text-slate-400">{note}</span>}</div>}
      {children}
    </section>
  );
}

export function Notice({ tone = "info", children }) {
  const style = { info: "border-sky-200 bg-sky-50 text-sky-900", warn: "border-amber-200 bg-amber-50 text-amber-900", ok: "border-emerald-200 bg-emerald-50 text-emerald-900", bad: "border-rose-200 bg-rose-50 text-rose-900" }[tone];
  return <div role={tone === "bad" ? "alert" : "note"} className={`rounded-xl border px-4 py-2.5 text-sm ${style}`}>{children}</div>;
}

export function Stat({ label, value, note, tone = "indigo", icon }) {
  const [a, b] = TONES[tone] || TONES.indigo;
  return (
    <div className="relative overflow-hidden rounded-2xl border border-slate-200 bg-white p-4 shadow-soft">
      <span className="absolute inset-x-0 top-0 h-1" style={{ background: `linear-gradient(90deg,${a},${b})` }} />
      <div className="flex items-center gap-2.5">
        {icon && <span className="grid h-10 w-10 shrink-0 place-items-center rounded-xl text-lg text-white" style={{ background: `linear-gradient(135deg,${a},${b})` }} aria-hidden="true">{icon}</span>}
        <div className="min-w-0"><div className="text-[11px] font-bold uppercase tracking-wider text-slate-500">{label}</div><div className="truncate text-2xl font-extrabold leading-tight">{value}</div></div>
      </div>
      {note && <div className="mt-1 text-xs text-slate-400">{note}</div>}
    </div>
  );
}

export function Field({ label, hint, children }) {
  return (
    <label className="block text-sm">
      <span className="font-semibold">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-slate-500">{hint}</span>}
    </label>
  );
}

export const inputClass = "mt-1 block w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-sm";

export function GradientButton({ children, ...props }) {
  return (
    <button type="button" {...props}
      className="rounded-full bg-[linear-gradient(120deg,#4f46e5,#7c3aed_45%,#ec4899)] px-6 py-2.5 font-bold text-white shadow-[0_12px_24px_-10px_rgba(124,58,237,.7)] transition hover:-translate-y-0.5 hover:brightness-110 disabled:translate-y-0 disabled:opacity-50">
      {children}
    </button>
  );
}

export function SoftButton({ children, ...props }) {
  return <button type="button" {...props} className="rounded-full border border-slate-300 bg-white px-4 py-1.5 text-sm font-semibold hover:border-brand hover:text-brand disabled:opacity-50">{children}</button>;
}

// A file chooser that shows the chosen name. `accept` is a hint for the browser only: the server checks the file.
export function FilePick({ label, hint, accept, file, onFile, required }) {
  const ref = useRef(null);
  return (
    <Field label={`${label}${required ? " *" : ""}`} hint={hint}>
      <span className="mt-1 flex items-center gap-3 rounded-xl border border-dashed border-slate-300 bg-slate-50 px-3 py-2">
        <button type="button" onClick={() => ref.current && ref.current.click()} className="rounded-full border border-slate-300 bg-white px-3 py-1 text-xs font-bold hover:border-brand hover:text-brand">Choose file</button>
        <span className="truncate text-sm text-slate-600">{file ? `${file.name} (${(file.size / 1024).toFixed(1)} KB)` : "No file chosen"}</span>
        {file && <button type="button" onClick={() => onFile(null)} className="ml-auto text-xs text-slate-400 hover:text-rose-600" aria-label={`Remove ${label}`}>remove</button>}
        <input ref={ref} type="file" accept={accept} className="sr-only" onChange={(e) => onFile(e.target.files[0] || null)} />
      </span>
    </Field>
  );
}

// An audio player for a file on the server (needs the login token, so it is fetched) or for a File the person chose.
export function Audio({ label, path, file }) {
  const { api } = useAuth();
  const [src, setSrc] = useState(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let url = null;
    let alive = true;
    setSrc(null);
    setError("");
    if (file) {
      url = URL.createObjectURL(file);
      setSrc(url);
    } else if (path) {
      api.fetchBlob(path).then(({ blob }) => { if (alive) { url = URL.createObjectURL(blob); setSrc(url); } }).catch((e) => alive && setError(e.message));
    }
    return () => { alive = false; if (url) URL.revokeObjectURL(url); };
  }, [api, path, file]);
  return (
    <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
      <div className="mb-1 text-xs font-bold uppercase tracking-wide text-slate-500">{label}</div>
      {error ? <div className="text-sm text-rose-700">{error}</div> : src ? <audio controls src={src} className="w-full" preload="metadata" /> : <div className="text-sm text-slate-400">Loading audio...</div>}
    </div>
  );
}

export function Download({ path, label, filename }) {
  const { api } = useAuth();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function go() {
    setBusy(true);
    setError("");
    try {
      const { blob, filename: name } = await api.fetchBlob(path, filename);
      saveBlob(blob, filename || name);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <span className="inline-flex flex-col">
      <SoftButton onClick={go} disabled={busy}>{busy ? "Preparing..." : label}</SoftButton>
      {error && <span className="text-xs text-rose-700">{error}</span>}
    </span>
  );
}

export function Table({ head, rows, className = "" }) {
  return (
    <div className={`overflow-x-auto ${className}`}>
      <table className="min-w-full text-left text-sm">
        <thead className="text-xs uppercase tracking-wide text-slate-500"><tr>{head.map((h) => <th key={h} className="py-2 pr-4">{h}</th>)}</tr></thead>
        <tbody>{rows.map((r, i) => <tr key={i} className="border-t border-slate-100 align-top">{r.map((c, j) => <td key={j} className="py-2 pr-4">{c}</td>)}</tr>)}</tbody>
      </table>
    </div>
  );
}

export function Tabs({ tabs, value, onChange }) {
  return (
    <div role="tablist" className="mb-4 flex flex-wrap gap-1 rounded-2xl bg-slate-100 p-1">
      {tabs.map(([id, label]) => (
        <button key={id} type="button" role="tab" aria-selected={value === id} onClick={() => onChange(id)}
          className={`rounded-xl px-4 py-1.5 text-sm font-semibold transition ${value === id ? "bg-white text-brand shadow-soft" : "text-slate-600 hover:text-brand"}`}>{label}</button>
      ))}
    </div>
  );
}

export const Mono = ({ children }) => <code className="break-all rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs">{children}</code>;

// ---- charts: plain SVG, geometry from stego.js ----
export function LineChart({ series, hLines = [], xLabel, yLabel, options, label }) {
  const c = lineChart(series, options);
  if (!c) return <p className="text-sm text-slate-500">Nothing to draw.</p>;
  return (
    <div>
      <svg viewBox={`0 0 ${c.w} ${c.h}`} width="100%" role="img" aria-label={label || yLabel}>
        {c.yTicks.map((t) => <g key={`y${t.v}`}><line x1={c.pad.l} x2={c.w - c.pad.r} y1={t.y} y2={t.y} stroke="#e4e9f5" /><text x={c.pad.l - 6} y={t.y + 3} fontSize="10" textAnchor="end" fill="#94a3b8">{t.v}</text></g>)}
        {c.xTicks.map((t) => <text key={`x${t.v}`} x={t.x} y={c.h - c.pad.b + 14} fontSize="10" textAnchor="middle" fill="#94a3b8">{t.v}</text>)}
        {hLines.map((l) => { const y = c.py(l.y); return y >= c.pad.t && y <= c.h - c.pad.b ? <g key={l.label}><line x1={c.pad.l} x2={c.w - c.pad.r} y1={y} y2={y} stroke={l.color || "#f43f5e"} strokeDasharray="5 4" /><text x={c.w - c.pad.r} y={y - 4} fontSize="10" textAnchor="end" fill={l.color || "#f43f5e"}>{l.label}</text></g> : null; })}
        {c.paths.map((p) => <path key={p.name} d={p.d} fill="none" stroke={p.color} strokeWidth="1.6" strokeDasharray={p.dash} strokeLinejoin="round" />)}
        {xLabel && <text x={(c.pad.l + c.w - c.pad.r) / 2} y={c.h - 2} fontSize="11" textAnchor="middle" fill="#64748b">{xLabel}</text>}
        {yLabel && <text x="10" y={c.pad.t + 8} fontSize="11" fill="#64748b">{yLabel}</text>}
      </svg>
      <Legend items={series.map((s) => ({ name: s.name, color: s.color }))} />
    </div>
  );
}

export function BarChart({ x, series, xLabel, yLabel, label }) {
  const c = barChart(x, series);
  if (!c) return <p className="text-sm text-slate-500">Nothing to draw.</p>;
  return (
    <div>
      <svg viewBox={`0 0 ${c.w} ${c.h}`} width="100%" role="img" aria-label={label || yLabel}>
        {c.yTicks.map((t) => <g key={t.v}><line x1={c.pad.l} x2={c.w - c.pad.r} y1={t.y} y2={t.y} stroke="#e4e9f5" /><text x={c.pad.l - 6} y={t.y + 3} fontSize="10" textAnchor="end" fill="#94a3b8">{t.v}</text></g>)}
        {c.bars.map((b, i) => <rect key={i} x={b.x} y={b.y} width={Math.max(b.w, 1)} height={Math.max(b.h, 0)} rx="2" fill={b.color}><title>{`${b.name}: ${b.value} at ${b.at}`}</title></rect>)}
        {c.xLabels.map((l) => <text key={l.v} x={l.x} y={c.h - c.pad.b + 14} fontSize="10" textAnchor="middle" fill="#94a3b8">{typeof l.v === "number" ? +l.v.toFixed(3) : l.v}</text>)}
        {xLabel && <text x={(c.pad.l + c.w - c.pad.r) / 2} y={c.h - 2} fontSize="11" textAnchor="middle" fill="#64748b">{xLabel}</text>}
        {yLabel && <text x="10" y={c.pad.t + 8} fontSize="11" fill="#64748b">{yLabel}</text>}
      </svg>
      {series.length > 1 && <Legend items={series.map((s) => ({ name: s.name, color: s.color }))} />}
    </div>
  );
}

function Legend({ items }) {
  return <div className="mt-1 flex flex-wrap gap-4 text-xs text-slate-500">{items.map((i) => <span key={i.name} className="flex items-center gap-1.5"><span className="h-2 w-5 rounded-full" style={{ background: i.color }} />{i.name}</span>)}</div>;
}

// The time of each stage as horizontal bars.
export function StageBars({ times, title }) {
  const { total, rows } = stageBars(times);
  if (!rows.length) return <p className="text-sm text-slate-500">Not available for this file.</p>;
  return (
    <div>
      <div className="mb-2 text-sm font-semibold">{title}: {fmtMs(total)} in total</div>
      <div className="space-y-2">
        {rows.map((r) => (
          <div key={r.label} className="grid grid-cols-1 items-center gap-1 text-sm sm:grid-cols-[minmax(0,1.4fr)_minmax(0,2fr)_80px] sm:gap-3">
            <span className="text-slate-600">{r.label}</span>
            <span className="h-3 overflow-hidden rounded-full bg-slate-100"><span className="block h-full rounded-full bg-[linear-gradient(90deg,#4f46e5,#ec4899)]" style={{ width: `${r.pct}%` }} /></span>
            <b className="text-right font-mono text-xs">{fmtMs(r.ms)}</b>
          </div>
        ))}
      </div>
    </div>
  );
}

// "Keys" panel: the steps of one side, and a key table with fingerprints (never the keys themselves).
export function KeyTable({ keys }) {
  return <Table head={["Key", "Taken from", "Bytes", "Used for", "Fingerprint"]} rows={keys.map(([name, from, size, used, fp]) => [<b key="n">{name}</b>, from, size, used, <Mono key="f">{fp}</Mono>])} />;
}
