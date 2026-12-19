import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { useAuth } from "../auth.jsx";
import DiffView from "../components/DiffView.jsx";
import { EmptyState, ErrorBox, Loading } from "../components/StateViews.jsx";
import {
  applyLabel, defaultSelection, hasLevel, isMigrationFinished, levelInfo, migrationSteps, resultHeadline, riskChange,
  saveBlob, selectedItems, toggleSelection,
} from "../migrate.js";
import { pollMigration } from "../poll.js";

function LevelBadge({ level }) {
  const info = levelInfo(level);
  return <span title={info.help} className={`rounded px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${info.badge}`}>{info.name}: {info.short}</span>;
}

function ItemCard({ item, checked, onToggle, disabled }) {
  const [open, setOpen] = useState(item.default_selected);
  return (
    <section className={`rounded border bg-white ${item.applicable ? "border-slate-200" : "border-dashed border-slate-300"}`}>
      <header className="flex flex-wrap items-center gap-3 px-3 py-2">
        {item.applicable ? (
          <input type="checkbox" aria-label={`Apply ${item.title}`} checked={checked} disabled={disabled} onChange={onToggle} className="h-4 w-4" />
        ) : (
          <span className="w-4 text-center text-slate-400" aria-hidden="true">-</span>
        )}
        <span className="font-mono text-sm">{item.file}</span>
        <LevelBadge level={item.level} />
        {!item.applicable && <span className="text-xs text-slate-500">suggestion only, not applied</span>}
        <button type="button" onClick={() => setOpen(!open)} className="ml-auto text-sm text-slate-600 underline">
          {open ? "Hide" : item.applicable ? "Show diff" : "Show suggestions"}
        </button>
      </header>
      {open && (
        <div className="space-y-3 border-t border-slate-100 px-3 py-3">
          {item.applicable && <DiffView diff={item.diff} />}
          {item.suggestions.length > 0 && (
            <ul className="space-y-2 text-sm">
              {item.suggestions.map((s, i) => (
                <li key={i} className="rounded bg-slate-50 px-3 py-2">
                  <span className="font-mono text-xs text-slate-500">line {s.line}</span>{" "}
                  {s.kind === "left-alone" && <span className="rounded bg-slate-200 px-1.5 text-xs">left unchanged</span>} {s.text}
                </li>
              ))}
            </ul>
          )}
          {item.notes.length > 0 && (
            <ul className="list-disc space-y-1 pl-5 text-sm text-slate-700">
              {item.notes.map((n, i) => <li key={i}>{n}</li>)}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}

function TestRun({ label, run }) {
  if (!run) return null;
  return (
    <div className="mt-2">
      <p className="text-sm font-medium">{label}: {run.status}{run.runner ? ` (${run.runner}, ${run.seconds}s)` : ""}</p>
      {run.output && <pre className="mt-1 max-h-48 overflow-auto rounded bg-slate-900 p-2 text-xs text-slate-100">{run.output}</pre>}
    </div>
  );
}

function Result({ migration, runTests, onDownload, downloading, projectId }) {
  const head = resultHeadline(migration);
  const change = riskChange(migration.risk_before, migration.risk_after);
  const tone = { good: "border-emerald-300 bg-emerald-50", bad: "border-red-300 bg-red-50", neutral: "border-slate-200 bg-white" }[head.tone];
  return (
    <div className={`rounded border p-4 ${tone}`} aria-live="polite">
      <h2 className="font-semibold">{head.text}</h2>
      {migration.reason && <p role="alert" className="mt-2 text-sm text-red-800">{migration.reason}</p>}

      {migration.status === "done" && (
        <>
          <div className="mt-3 flex items-center gap-4">
            <div className="rounded bg-white px-4 py-2 text-center shadow-sm"><div className="text-xs text-slate-500">Risk before</div><div className="text-2xl font-semibold">{migration.risk_before ?? "-"}</div></div>
            <span aria-hidden="true" className="text-xl">&rarr;</span>
            <div className="rounded bg-white px-4 py-2 text-center shadow-sm"><div className="text-xs text-slate-500">Risk after</div><div className="text-2xl font-semibold">{migration.risk_after ?? "-"}</div></div>
            <p className={`text-sm ${change.direction === "rose" ? "text-red-700" : "text-slate-700"}`}>{change.text}</p>
          </div>
          <div className="mt-4 flex flex-wrap gap-3 text-sm">
            {migration.download_url && (
              <button type="button" onClick={onDownload} disabled={downloading} className="rounded bg-slate-900 px-3 py-1.5 text-white hover:bg-slate-700 disabled:opacity-50">
                {downloading ? "Preparing..." : "Download patched ZIP"}
              </button>
            )}
            {migration.new_scan_id && <Link to={`/scans/${migration.new_scan_id}/findings`} className="rounded border border-slate-300 px-3 py-1.5 hover:bg-slate-50">Findings after the patch</Link>}
            {projectId && <Link to={`/projects/${projectId}/history`} className="rounded border border-slate-300 px-3 py-1.5 hover:bg-slate-50">History</Link>}
          </div>
          <p className="mt-3 text-xs text-slate-500">Your uploaded code was not changed: the patches were applied to a copy.</p>
        </>
      )}

      {migration.warnings.length > 0 && (
        <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-amber-900">{migration.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>
      )}
      {migration.items.length > 0 && (
        <ul className="mt-3 space-y-1 text-sm">
          {migration.items.map((r) => (
            <li key={r.id}><span className="font-mono">{r.id}</span>: {r.status}{r.reason ? ` (${r.reason})` : ""}</li>
          ))}
        </ul>
      )}
      {runTests && migration.tests && (migration.tests.baseline || migration.tests.patched) && (
        <div className="mt-3 border-t border-slate-200 pt-3">
          <TestRun label="Your tests before the patch" run={migration.tests.baseline} />
          <TestRun label="Your tests after the patch" run={migration.tests.patched} />
        </div>
      )}
    </div>
  );
}

// Dry-run diffs, per-file accept/reject, apply to a copy, watch the steps, download the ZIP.
export default function MigratePage() {
  const { scanId } = useParams();
  const { api } = useAuth();
  const [plan, setPlan] = useState(null);
  const [scan, setScan] = useState(null);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState(new Set());
  const [runTests, setRunTests] = useState(true);
  const [migration, setMigration] = useState(null);
  const [busy, setBusy] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const stop = useRef(null);

  useEffect(() => () => stop.current && stop.current.abort(), []);

  const load = useCallback(async () => {
    setError("");
    setPlan(null);
    try {
      const [p, s] = await Promise.all([api.migratePlan(scanId), api.getScan(scanId)]);
      setPlan(p);
      setScan(s);
      setSelected(defaultSelection(p.items));
    } catch (err) {
      setError(err.message || "Could not build the migration plan.");
    }
  }, [api, scanId]);

  useEffect(() => { load(); }, [load]);

  const items = plan ? plan.items : [];
  const chosen = useMemo(() => selectedItems(items, selected), [items, selected]);

  async function apply() {
    setError("");
    setBusy(true);
    try {
      const started = await api.migrate(scanId, chosen.map((i) => i.id), runTests);
      setMigration(started);
      stop.current = new AbortController();
      const last = await pollMigration(api.getMigration, started.id, { onUpdate: setMigration, signal: stop.current.signal });
      if (last) setMigration(last);
    } catch (err) {
      setError(err.message || "The migration failed.");
    } finally {
      setBusy(false);
    }
  }

  async function download() {
    setDownloading(true);
    try {
      const { blob, filename } = await api.downloadPatched(migration.id);
      saveBlob(blob, filename);
    } catch (err) {
      setError(err.message || "The download failed.");
    } finally {
      setDownloading(false);
    }
  }

  const finished = isMigrationFinished(migration);
  const locked = busy || Boolean(migration && !finished);

  return (
    <div className="max-w-4xl">
      <Link to={`/scans/${scanId}/findings`} className="text-sm text-slate-500 hover:underline">&larr; Findings</Link>
      <h1 className="mb-1 mt-2 text-xl font-semibold">Migrate: scan #{scanId}</h1>
      <p className="mb-4 text-sm text-slate-600">
        This is a preview. Nothing is changed until you press Apply, and even then the patches go onto a copy: your upload stays as it is.
      </p>

      {error && <ErrorBox message={error} onRetry={plan ? undefined : load} />}
      {!error && plan === null && <Loading text="Building the migration plan..." />}

      {plan && items.length === 0 && <EmptyState>Nothing to migrate: this scan has no findings.</EmptyState>}

      {plan && items.length > 0 && (
        <>
          {(plan.notices || []).map((n, i) => <p key={i} role="note" className="mb-3 rounded bg-amber-50 px-3 py-2 text-sm text-amber-900">{n}</p>)}
          <p className="mb-3 text-sm text-slate-700">
            {plan.summary.applicable} patch{plan.summary.applicable === 1 ? "" : "es"} can be applied in {plan.summary.files} file{plan.summary.files === 1 ? "" : "s"};{" "}
            {plan.summary.C} suggestion{plan.summary.C === 1 ? "" : "s"} {plan.summary.C === 1 ? "is" : "are"} for you to do by hand.
            {scan && scan.warning ? ` Note: ${scan.warning}` : ""}
          </p>
          <div className="space-y-3">
            {items.map((item) => (
              <ItemCard key={item.id} item={item} checked={selected.has(item.id)} disabled={locked}
                        onToggle={() => setSelected(toggleSelection(selected, item))} />
            ))}
          </div>

          {!migration && (
            <div className="mt-5 rounded border border-slate-200 bg-white p-4">
              {hasLevel(items, selected, "B") && (
                <p role="note" className="mb-3 rounded bg-amber-50 px-3 py-2 text-sm text-amber-900">
                  You ticked a Level B patch: it changes a protocol. The program on the other end of the connection must be migrated as well,
                  and stored keys must be regenerated.
                </p>
              )}
              <label className="flex items-start gap-2 text-sm">
                <input type="checkbox" checked={runTests} onChange={(e) => setRunTests(e.target.checked)} disabled={locked} className="mt-1" />
                <span>
                  Run my project's tests before and after, and roll back if the patch breaks them.
                  <span className="block text-xs text-slate-500">This runs your uploaded code on the server. Use it for your own projects only.</span>
                </span>
              </label>
              <button type="button" onClick={apply} disabled={chosen.length === 0 || locked}
                      className="mt-4 rounded bg-slate-900 px-4 py-2 text-white hover:bg-slate-700 disabled:opacity-50">
                {busy ? "Working..." : applyLabel(chosen.length)}
              </button>
            </div>
          )}
        </>
      )}

      {migration && (
        <div className="mt-5 space-y-4">
          {!finished && (
            <ol className="rounded border border-slate-200 bg-white p-4 text-sm" aria-label="Migration progress">
              {migrationSteps(migration, runTests).map((s) => (
                <li key={s.key} className={s.state === "todo" ? "text-slate-400" : s.state === "active" ? "font-medium" : "text-slate-700"}>
                  {s.state === "done" ? "✔ " : s.state === "active" ? "… " : "○ "}{s.label}
                </li>
              ))}
            </ol>
          )}
          {finished && <Result migration={migration} runTests={runTests} onDownload={download} downloading={downloading} projectId={scan && scan.project_id} />}
        </div>
      )}
    </div>
  );
}
