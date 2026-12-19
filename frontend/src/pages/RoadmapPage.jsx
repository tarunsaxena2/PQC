import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { useAuth } from "../auth.jsx";
import RiskBadge from "../components/RiskBadge.jsx";
import { EmptyState, ErrorBox, Loading } from "../components/StateViews.jsx";
import { SEVERITIES } from "../findings.js";
import { cleanAssumptions, formatNistDate, moscaBars, phaseStyle, unverifiedCount } from "../week4.js";

const FIELDS = [
  ["sensitivity", "Data sensitivity (0-1)"],
  ["shelf_life_years", "X: years the data must stay secret"],
  ["migration_years", "Y: years the migration takes"],
  ["years_to_crqc", "Z: years until a quantum computer"],
];

// What to migrate first: findings in four phases, the harvest-now-decrypt-later check, and the NIST milestones.
export default function RoadmapPage() {
  const { scanId } = useParams();
  const { api } = useAuth();
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [form, setForm] = useState({});

  const load = useCallback(async (assumptions = {}) => {
    setError("");
    try {
      setData(await api.getRoadmap(scanId, assumptions));
    } catch (err) {
      setData(null);
      setError(err.status === 404 ? "This scan does not exist or is not yours." : err.status === 409 ? err.message : err.message || "Could not load the roadmap.");
    }
  }, [api, scanId]);

  useEffect(() => { load(); }, [load]);

  const bars = useMemo(() => (data ? moscaBars(data.mosca) : null), [data]);

  function onApply(event) {
    event.preventDefault();
    load(cleanAssumptions(form));
  }

  return (
    <div className="max-w-5xl">
      <Link to={`/scans/${scanId}/findings`} className="text-sm text-slate-500 hover:underline">&larr; Findings</Link>
      <div className="mb-4 mt-2 flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-xl font-semibold">Migration roadmap: scan #{scanId}</h1>
        <Link to={`/scans/${scanId}/reports`} className="rounded border border-slate-300 px-3 py-1.5 text-sm hover:bg-slate-50">Reports</Link>
      </div>
      {error && <ErrorBox message={error} onRetry={() => load()} />}
      {!error && data === null && <Loading text="Building the roadmap..." />}
      {data && data.total === 0 && <EmptyState>No cryptography found in this scan, so there is nothing to plan. Static analysis can miss things: see the limitations in the README.</EmptyState>}

      {data && data.total > 0 && (
        <>
          <div className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
            {SEVERITIES.map((band) => (
              <div key={band} className="rounded border border-slate-200 bg-white p-3 text-center">
                <div className="text-2xl font-semibold">{data.bands[band] || 0}</div>
                <RiskBadge severity={band} />
              </div>
            ))}
          </div>

          <section className="mb-6 rounded border border-slate-200 bg-white p-4" aria-labelledby="mosca">
            <h2 id="mosca" className="mb-1 font-semibold">Harvest now, decrypt later (Mosca's inequality)</h2>
            <div className="mb-1 text-sm text-slate-600">Data must stay safe: X + Y = {bars.left} years</div>
            <div className="mb-2 h-3 rounded bg-slate-100"><div className={`h-3 rounded ${bars.atRisk ? "bg-red-500" : "bg-emerald-500"}`} style={{ width: `${bars.leftPct}%` }} /></div>
            <div className="mb-1 text-sm text-slate-600">Quantum computer arrives: Z = {bars.right} years</div>
            <div className="mb-3 h-3 rounded bg-slate-100"><div className="h-3 rounded bg-slate-500" style={{ width: `${bars.rightPct}%` }} /></div>
            <p className={`text-sm ${bars.atRisk ? "text-red-800" : "text-emerald-800"}`}>{data.mosca.text}</p>
            <form onSubmit={onApply} className="mt-3 flex flex-wrap items-end gap-3 text-sm">
              {FIELDS.map(([key, label]) => (
                <label key={key} className="flex flex-col">
                  <span className="text-slate-600">{label}</span>
                  <input type="number" step="any" placeholder={String(data.assumptions[key])} value={form[key] ?? ""}
                    onChange={(e) => setForm({ ...form, [key]: e.target.value })} className="w-28 rounded border border-slate-300 px-2 py-1" />
                </label>
              ))}
              <button type="submit" className="rounded bg-slate-900 px-3 py-1.5 text-white hover:bg-slate-700">Recalculate</button>
            </form>
            <p className="mt-2 text-xs text-slate-500">These are your assumptions, not facts. Public-key encryption and key exchange carry this risk; signatures do not.</p>
          </section>

          <h2 className="mb-2 font-semibold">Migrate first: the highest risks</h2>
          <div className="mb-6 overflow-x-auto rounded border border-slate-200 bg-white">
            <table className="min-w-full text-left text-sm">
              <thead className="bg-slate-50 text-slate-600">
                <tr><th className="px-3 py-2">#</th><th className="px-3 py-2">Risk</th><th className="px-3 py-2">File</th><th className="px-3 py-2">Algorithm</th><th className="px-3 py-2">Phase</th><th className="px-3 py-2">Recommended</th></tr>
              </thead>
              <tbody>
                {data.top.map((item, i) => (
                  <tr key={`${item.file}:${item.line}:${i}`} className="border-t border-slate-100">
                    <td className="px-3 py-2">{i + 1}</td>
                    <td className="px-3 py-2"><RiskBadge severity={item.severity} risk={item.risk} /></td>
                    <td className="px-3 py-2 font-mono">{item.finding_id ? <Link to={`/findings/${item.finding_id}`} className="hover:underline">{item.file}:{item.line}</Link> : `${item.file}:${item.line}`}</td>
                    <td className="px-3 py-2">{item.algo}</td>
                    <td className="px-3 py-2">{item.phase_label}</td>
                    <td className="px-3 py-2 text-slate-600">{item.recommendation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <h2 className="mb-2 font-semibold">By phase</h2>
          <div className="mb-6 space-y-2">
            {data.phases.map((phase) => (
              <details key={phase.phase} open={phase.phase === 0 && phase.count > 0} className={`rounded border p-3 ${phaseStyle(phase.phase)}`}>
                <summary className="cursor-pointer font-medium">{phase.label} ({phase.count}): <span className="font-normal">{phase.reason}</span></summary>
                {phase.count === 0 ? <p className="mt-2 text-sm">Nothing in this phase.</p> : (
                  <ul className="mt-2 space-y-1 text-sm">
                    {phase.items.map((item, i) => (
                      <li key={`${item.file}:${item.line}:${i}`} className="flex flex-wrap items-center gap-2">
                        <RiskBadge severity={item.severity} risk={item.risk} />
                        <span className="font-mono">{item.file}:{item.line}</span>
                        <span>{item.algo}</span>
                        <span className="text-slate-600">{item.why}</span>
                      </li>
                    ))}
                    {phase.truncated && <li className="text-xs">Only the first {phase.items.length} are listed; open the Findings page for the rest.</li>}
                  </ul>
                )}
              </details>
            ))}
          </div>

          <h2 className="mb-2 font-semibold">NIST timeline</h2>
          {unverifiedCount(data.nist_timeline) > 0 && (
            <p role="note" className="mb-2 rounded bg-amber-50 px-3 py-2 text-sm text-amber-900">
              {unverifiedCount(data.nist_timeline)} of {data.nist_timeline.length} milestones are not yet checked against the official NIST page. Check each one at its source before you quote it in the report.
            </p>
          )}
          <ol className="space-y-2">
            {data.nist_timeline.map((m) => (
              <li key={m.id} className="rounded border border-slate-200 bg-white p-3 text-sm">
                <div className="font-medium">{formatNistDate(m.date)}: {m.title}</div>
                <div className="text-slate-600">{m.detail}</div>
                <a href={m.source} target="_blank" rel="noreferrer" className="text-xs text-slate-500 underline">{m.verified ? `verified ${m.checked_on}` : "not verified yet"}: source</a>
              </li>
            ))}
          </ol>
        </>
      )}
    </div>
  );
}
