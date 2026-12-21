import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { useAuth } from "../auth.jsx";
import { EmptyState, ErrorBox, Loading } from "../components/StateViews.jsx";
import { chartPoints, historyRows } from "../migrate.js";

function formatDate(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "" : date.toLocaleString();
}

// The risk score of every scan of a project, oldest to newest: the drop after a migration is the result.
export default function HistoryPage() {
  const { projectId } = useParams();
  const { api } = useAuth();
  const [scans, setScans] = useState(null);
  const [name, setName] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setError("");
    setScans(null);
    try {
      const [list, projects] = await Promise.all([api.listProjectScans(projectId), api.listProjects()]);
      setScans(list);
      const project = projects.find((p) => String(p.id) === String(projectId));
      setName(project ? project.name : "");
    } catch (err) {
      setError(err.status === 404 ? "This project does not exist or is not yours." : err.message || "Could not load the history.");
    }
  }, [api, projectId]);

  useEffect(() => { load(); }, [load]);

  const chart = useMemo(() => chartPoints(scans || []), [scans]);
  const rows = useMemo(() => historyRows(scans || []), [scans]);

  return (
    <div className="max-w-4xl">
      <Link to="/projects" className="text-sm text-slate-500 hover:underline">&larr; Projects</Link>
      <h1 className="mb-4 mt-2 text-xl font-semibold">History{name ? `: ${name}` : ""}</h1>
      {error && <ErrorBox message={error} onRetry={load} />}
      {!error && scans === null && <Loading text="Loading history..." />}
      {scans !== null && scans.length === 0 && <EmptyState>No scans yet. Upload a project to start.</EmptyState>}

      {scans !== null && scans.length > 0 && (
        <>
          {chart.points.length < 2 && (
            <p className="mb-3 rounded bg-slate-100 px-3 py-2 text-sm text-slate-600">
              The trend needs two scans with a score. Apply a patch on the Migrate page and the re-scan will show up here.
            </p>
          )}
          <svg viewBox={`0 0 ${chart.width} ${chart.height}`} role="img" aria-label="Risk score of each scan over time" className="mb-4 w-full rounded border border-slate-200 bg-white">
            {chart.ticks.map((t) => (
              <g key={t.value}>
                <line x1={chart.pad} x2={chart.width - chart.pad} y1={t.y} y2={t.y} stroke="#e2e8f0" />
                <text x={chart.pad - 6} y={t.y + 4} textAnchor="end" fontSize="10" fill="#64748b">{t.value}</text>
              </g>
            ))}
            {chart.points.length > 1 && <path d={chart.path} fill="none" stroke="#334155" strokeWidth="2" />}
            {chart.points.map((p) => (
              <g key={p.scan.id}>
                <circle cx={p.x} cy={p.y} r="5" fill={p.scan.kind === "patched" ? "#059669" : "#334155"} />
                <text x={p.x} y={p.y - 9} textAnchor="middle" fontSize="10" fill="#0f172a">{p.scan.risk_score}</text>
                <text x={p.x} y={chart.height - chart.pad + 16} textAnchor="middle" fontSize="10" fill="#64748b">#{p.scan.id}</text>
              </g>
            ))}
          </svg>
          <p className="mb-3 text-xs text-slate-500">
            <span className="mr-1 inline-block h-2 w-2 rounded-full bg-slate-700" /> uploaded
            <span className="ml-3 mr-1 inline-block h-2 w-2 rounded-full bg-emerald-600" /> after a patch. Lower is better.
          </p>

          <div className="overflow-x-auto rounded border border-slate-200 bg-white">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50">
                <tr>{["Scan", "When", "Source", "Findings", "Risk", "Change", ""].map((h) => <th key={h} className="px-3 py-2 font-medium">{h}</th>)}</tr>
              </thead>
              <tbody>
                {rows.map((s) => (
                  <tr key={s.id} className="border-b border-slate-100">
                    <td className="px-3 py-2">#{s.id}</td>
                    <td className="px-3 py-2">{formatDate(s.created_at)}</td>
                    <td className="px-3 py-2">{s.kind === "patched" ? `after patch (from #${s.parent_scan_id})` : "upload"}</td>
                    <td className="px-3 py-2 tabular-nums">{s.status === "done" ? s.total_findings : s.status}</td>
                    <td className="px-3 py-2 tabular-nums">{s.risk_score ?? "-"}</td>
                    <td className={`px-3 py-2 tabular-nums ${s.delta < 0 ? "text-emerald-700" : s.delta > 0 ? "text-red-700" : ""}`}>
                      {s.delta === null ? "-" : s.delta > 0 ? `+${s.delta}` : s.delta}
                    </td>
                    <td className="px-3 py-2">
                      {s.status === "done" && (
                        <span className="flex gap-3">
                          <Link to={`/scans/${s.id}/findings`} className="underline">Findings</Link>
                          <Link to={`/scans/${s.id}/migrate`} className="underline">Migrate</Link>
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
