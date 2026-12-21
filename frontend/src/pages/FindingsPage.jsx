import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { useAuth } from "../auth.jsx";
import RiskBadge from "../components/RiskBadge.jsx";
import { EmptyState, ErrorBox, Loading } from "../components/StateViews.jsx";
import { SEVERITIES, countBySeverity, filterFindings, sortFindings } from "../findings.js";

const COLUMNS = [
  ["file", "File"],
  ["line", "Line"],
  ["algo", "Algorithm"],
  ["risk", "Risk"],
  ["hndl_flag", "HNDL"],
  ["rule_id", "Rule"],
];

// All findings of one scan. The server returns the full list (riskiest first); sort and filters work in the browser.
export default function FindingsPage() {
  const { scanId } = useParams();
  const { api } = useAuth();
  const navigate = useNavigate();
  const [items, setItems] = useState(null);
  const [scan, setScan] = useState(null);
  const [error, setError] = useState("");
  const [sort, setSort] = useState({ key: "risk", direction: "desc" });
  const [filters, setFilters] = useState({ severity: "", file: "", hndlOnly: false });

  const load = useCallback(async () => {
    setError("");
    setItems(null);
    try {
      const [meta, list] = await Promise.all([api.getScan(scanId), api.listFindings(scanId)]);
      setScan(meta);
      setItems(list.items);
    } catch (err) {
      setError(err.message || "Could not load the findings.");
    }
  }, [api, scanId]);

  useEffect(() => { load(); }, [load]);

  const rows = useMemo(() => (items ? sortFindings(filterFindings(items, filters), sort.key, sort.direction) : []), [items, filters, sort]);
  const counts = useMemo(() => countBySeverity(items || []), [items]);

  function toggleSort(key) {
    setSort((s) => (s.key === key ? { key, direction: s.direction === "asc" ? "desc" : "asc" } : { key, direction: key === "file" || key === "rule_id" || key === "algo" ? "asc" : "desc" }));
  }

  const open = (id) => navigate(`/findings/${id}`);
  const arrow = (key) => (sort.key === key ? (sort.direction === "asc" ? " ▲" : " ▼") : "");

  return (
    <div>
      <Link to="/projects" className="text-sm text-slate-500 hover:underline">&larr; Projects</Link>
      <div className="mb-1 mt-2 flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-xl font-semibold">Findings{scan ? `: scan #${scan.id}` : ""}</h1>
        {scan && scan.status === "done" && (
          <span className="flex gap-2 text-sm">
            <Link to={`/scans/${scan.id}/migrate`} className="rounded bg-slate-900 px-3 py-1.5 text-white hover:bg-slate-700">Migrate</Link>
            <Link to={`/scans/${scan.id}/roadmap`} className="rounded border border-slate-300 px-3 py-1.5 hover:bg-slate-50">Roadmap</Link>
            <Link to={`/scans/${scan.id}/reports`} className="rounded border border-slate-300 px-3 py-1.5 hover:bg-slate-50">Reports</Link>
            <Link to={`/projects/${scan.project_id}/history`} className="rounded border border-slate-300 px-3 py-1.5 hover:bg-slate-50">History</Link>
          </span>
        )}
      </div>
      {scan && scan.status !== "done" && (
        <p className="mb-3 text-sm text-amber-800">This scan is {scan.status}, so the list may be empty or incomplete.</p>
      )}
      {scan && scan.warning && <p className="mb-3 text-sm text-amber-800">{scan.warning}</p>}
      {error && <ErrorBox message={error} onRetry={load} />}
      {!error && items === null && <Loading text="Loading findings..." />}

      {items !== null && items.length === 0 && <EmptyState>No findings in this scan.</EmptyState>}

      {items !== null && items.length > 0 && (
        <>
          <div className="mb-3 flex flex-wrap items-end gap-3 text-sm">
            <label>
              <span className="mb-1 block font-medium">Severity</span>
              <select
                name="severity"
                value={filters.severity}
                onChange={(e) => setFilters({ ...filters, severity: e.target.value })}
                className="rounded border border-slate-300 px-2 py-1.5"
              >
                <option value="">All ({items.length})</option>
                {SEVERITIES.map((s) => (
                  <option key={s} value={s}>{s} ({counts[s]})</option>
                ))}
              </select>
            </label>
            <label>
              <span className="mb-1 block font-medium">File</span>
              <input
                type="search"
                name="file-filter"
                placeholder="part of a path"
                value={filters.file}
                onChange={(e) => setFilters({ ...filters, file: e.target.value })}
                className="rounded border border-slate-300 px-2 py-1.5"
              />
            </label>
            <label className="flex items-center gap-2 pb-1.5">
              <input type="checkbox" checked={filters.hndlOnly} onChange={(e) => setFilters({ ...filters, hndlOnly: e.target.checked })} />
              HNDL only
            </label>
            <span className="pb-1.5 text-slate-500">{rows.length} of {items.length} shown</span>
          </div>

          {rows.length === 0 ? (
            <EmptyState>No finding matches these filters.</EmptyState>
          ) : (
            <div className="overflow-x-auto rounded border border-slate-200 bg-white">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-200 bg-slate-50">
                  <tr>
                    {COLUMNS.map(([key, label]) => (
                      <th key={key} aria-sort={sort.key === key ? (sort.direction === "asc" ? "ascending" : "descending") : "none"} className="px-3 py-2">
                        <button type="button" onClick={() => toggleSort(key)} className="font-medium hover:underline">
                          {label}{arrow(key)}
                        </button>
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {rows.map((f) => (
                    <tr key={f.id} onClick={() => open(f.id)} className="cursor-pointer border-b border-slate-100 hover:bg-slate-50">
                      <td className="px-3 py-2">
                        <Link to={`/findings/${f.id}`} onClick={(e) => e.stopPropagation()} className="font-mono text-slate-900 hover:underline">{f.file}</Link>
                      </td>
                      <td className="px-3 py-2 tabular-nums">{f.line}</td>
                      <td className="px-3 py-2">{f.algo}</td>
                      <td className="px-3 py-2"><RiskBadge severity={f.severity} risk={f.risk} /></td>
                      <td className="px-3 py-2">{f.hndl_flag ? <span className="rounded bg-purple-100 px-2 py-0.5 text-xs font-medium text-purple-800">HNDL</span> : <span className="text-slate-400">-</span>}</td>
                      <td className="px-3 py-2 font-mono text-xs text-slate-600">{f.rule_id}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
}
