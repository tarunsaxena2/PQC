import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { useAuth } from "../auth.jsx";
import RiskBadge from "../components/RiskBadge.jsx";
import { EmptyState, ErrorBox, Loading } from "../components/StateViews.jsx";
import { fmtMs, fmtNum } from "../stego.js";
import { LEVEL_COLOR, barRows, defaultSelection, projectState, severitySegments, shortDate, sparkline, trend } from "../dashboard.js";

const REFRESH_MS = 15000;

// The home page. Same structure as the ColdTrust dashboard: numbers on top, one card per project, a chart and a table for the
// selected project, then the summaries across all projects.
export default function DashboardPage() {
  const { api } = useAuth();
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState(null);

  const load = useCallback(async (quiet) => {
    try {
      const next = await api.getDashboard();
      setData(next);
      setError("");
      setSelected((current) => (next.projects.some((p) => p.id === current) ? current : defaultSelection(next.projects)));
    } catch (err) {
      if (!quiet) setError(err.message || "Could not load the dashboard.");
    }
  }, [api]);

  useEffect(() => {
    load(false);
    const timer = setInterval(() => { if (!document.hidden) load(true); }, REFRESH_MS);
    return () => clearInterval(timer);
  }, [load]);

  if (error) return <ErrorBox message={error} onRetry={() => load(false)} />;
  if (!data) return <Loading text="Loading your dashboard..." />;

  const { totals } = data;
  const attention = totals.critical + totals.high;
  const current = data.projects.find((p) => p.id === selected) || null;
  const firstProject = data.projects[0];

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Kpi label="Projects" value={totals.projects} icon="📁" from="#4f46e5" to="#7c3aed" />
        <Kpi label="Scans" value={totals.scans} icon="🔍" from="#06b6d4" to="#3b82f6" />
        <Kpi label="Findings now" value={totals.findings} icon="🧬" from="#ec4899" to="#f43f5e" hint="in the newest scan of each project" />
        <Kpi label="Need attention" value={attention} icon={attention ? "⚠️" : "✅"} from={attention ? "#f97316" : "#10b981"} to={attention ? "#f43f5e" : "#06b6d4"}
          hint={totals.avg_risk === null ? "Critical and High" : `Critical and High · average risk ${totals.avg_risk}`} tone={attention ? "text-rose-600" : "text-emerald-600"} />
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm text-slate-500">Quick actions:</span>
        <Link to={firstProject ? `/projects/${firstProject.id}/scan` : "/projects"} className="rounded-full bg-brand px-4 py-1.5 text-sm font-bold text-white bg-[linear-gradient(120deg,#4f46e5,#7c3aed_45%,#ec4899)] shadow-[0_10px_20px_-10px_rgba(124,58,237,.7)] hover:brightness-110">
          {firstProject ? "New scan" : "Create a project"}
        </Link>
        <Link to="/projects" className="rounded-full border border-slate-300 bg-white px-4 py-1.5 text-sm font-semibold hover:border-brand hover:text-brand">All projects</Link>
        {current && current.latest_done && (
          <Link to={`/scans/${current.latest_done.id}/roadmap`} className="rounded-full border border-slate-300 bg-white px-4 py-1.5 text-sm font-semibold hover:border-brand hover:text-brand">Roadmap of {current.name}</Link>
        )}
        <Link to="/mlkem" className="rounded-full border border-slate-300 bg-white px-4 py-1.5 text-sm font-semibold hover:border-brand hover:text-brand">ML-KEM demo</Link>
      </div>

      <StegoBand stego={data.stego} />

      {data.projects.length === 0 ? (
        <EmptyState>
          No projects yet. <Link to="/projects" className="font-semibold text-brand underline">Create your first project</Link>, upload a ZIP and the findings appear here.
        </EmptyState>
      ) : (
        <>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {data.projects.map((p) => <ProjectCard key={p.id} project={p} selected={p.id === selected} onSelect={() => setSelected(p.id)} />)}
          </div>
          {current && <ProjectDetail project={current} />}
        </>
      )}

      {totals.findings > 0 && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card title="Findings by algorithm" note="newest scan of each project">
            <div className="space-y-2.5">
              {barRows(data.algorithms).map((row, i) => (
                <div key={row.label} className="grid grid-cols-[90px_1fr_32px] items-center gap-3 text-sm">
                  <span className="font-mono font-semibold">{row.label}</span>
                  <span className="h-3 overflow-hidden rounded-full bg-slate-100">
                    <span className="block h-full rounded-full" style={{ width: `${row.pct}%`, background: BAR_GRADIENTS[i % BAR_GRADIENTS.length] }} />
                  </span>
                  <b className="text-right">{row.value}</b>
                </div>
              ))}
            </div>
          </Card>
          <Card title="Severity mix" note="all projects together">
            <div className="flex h-5 overflow-hidden rounded-full bg-slate-100" role="img" aria-label="Severity mix">
              {severitySegments(data.severity).map((s) => <span key={s.level} style={{ width: `${s.pct}%`, background: s.color }} title={`${s.level}: ${s.value}`} />)}
            </div>
            <ul className="mt-4 grid grid-cols-2 gap-2 text-sm">
              {Object.entries(data.severity).map(([level, n]) => (
                <li key={level} className="flex items-center gap-2"><span className="h-3 w-3 rounded-full" style={{ background: LEVEL_COLOR[level] }} />{level}<b className="ml-auto">{n}</b></li>
              ))}
            </ul>
          </Card>
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="lg:col-span-2">
          <Card title="Fix these first" note="highest risk across your projects">
            {data.top_findings.length === 0 ? <p className="text-sm text-slate-500">Nothing to fix yet: run a scan.</p> : (
              <div className="overflow-x-auto">
                <table className="min-w-full text-left text-sm">
                  <thead className="text-xs uppercase tracking-wide text-slate-500"><tr><th className="py-2 pr-3">Risk</th><th className="pr-3">File</th><th className="pr-3">Algorithm</th><th>Project</th></tr></thead>
                  <tbody>
                    {data.top_findings.map((f) => (
                      <tr key={f.id} className="border-t border-slate-100">
                        <td className="py-2 pr-3"><RiskBadge severity={f.severity} risk={f.risk} /></td>
                        <td className="pr-3 font-mono"><Link to={`/findings/${f.id}`} className="hover:underline">{f.file}:{f.line}</Link></td>
                        <td className="pr-3">{f.algo}{f.hndl_flag ? <span title="exposed to harvest now, decrypt later" className="ml-1">⏳</span> : null}</td>
                        <td className="text-slate-500">{f.project_name}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>
        <Card title="Recent scans">
          {data.recent_scans.length === 0 ? <p className="text-sm text-slate-500">No scans yet.</p> : (
            <ul className="space-y-2.5 text-sm">
              {data.recent_scans.map((s) => (
                <li key={s.id} className="flex items-center gap-2">
                  <span className={`h-2.5 w-2.5 rounded-full ${STATUS_DOT[s.status] || "bg-slate-300"}`} title={s.status} />
                  <Link to={`/scans/${s.id}/findings`} className="font-semibold hover:underline">#{s.id}</Link>
                  <span className="truncate text-slate-500">{s.project_name}</span>
                  <span className="ml-auto whitespace-nowrap text-xs text-slate-400">{shortDate(s.created_at)}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </div>
  );
}

const BAR_GRADIENTS = ["linear-gradient(90deg,#4f46e5,#7c3aed)", "linear-gradient(90deg,#ec4899,#f43f5e)", "linear-gradient(90deg,#06b6d4,#3b82f6)",
  "linear-gradient(90deg,#f59e0b,#f97316)", "linear-gradient(90deg,#10b981,#06b6d4)", "linear-gradient(90deg,#7c3aed,#ec4899)", "linear-gradient(90deg,#3b82f6,#4f46e5)"];
const STATUS_DOT = { done: "bg-emerald-500", running: "bg-cyan-500 animate-pulse", queued: "bg-cyan-300", failed: "bg-rose-500" };

function Kpi({ label, value, icon, from, to, hint, tone = "" }) {
  return (
    <div className="relative overflow-hidden rounded-2xl border border-slate-200 bg-white p-4 shadow-soft">
      <span className="absolute inset-x-0 top-0 h-1" style={{ background: `linear-gradient(90deg,${from},${to})` }} />
      <div className="flex items-center gap-3">
        <span className="grid h-11 w-11 place-items-center rounded-xl text-xl text-white" style={{ background: `linear-gradient(135deg,${from},${to})` }} aria-hidden="true">{icon}</span>
        <div>
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-500">{label}</div>
          <div className={`text-3xl font-extrabold leading-tight ${tone}`}>{value}</div>
        </div>
      </div>
      {hint && <div className="mt-1.5 text-xs text-slate-400">{hint}</div>}
    </div>
  );
}

function Card({ title, note, children }) {
  return (
    <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-soft">
      <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2"><b>{title}</b>{note && <span className="text-xs text-slate-400">{note}</span>}</div>
      {children}
    </div>
  );
}

function ProjectCard({ project, selected, onSelect }) {
  const state = projectState(project);
  const done = project.latest_done;
  const spark = sparkline(project.history);
  const total = done ? done.total_findings : null;
  return (
    <div role="button" tabIndex={0} onClick={onSelect} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onSelect(); } }} aria-pressed={selected}
      className={`cursor-pointer rounded-2xl border border-slate-200 bg-white p-4 shadow-soft transition hover:-translate-y-0.5 hover:shadow-card ${selected ? "ring-2 ring-brand" : ""}`}
      style={{ borderTop: `4px solid ${state.color}` }}>
      <div className="flex items-center justify-between gap-2">
        <b className="truncate">{project.name}</b>
        <span className="rounded-full px-2.5 py-0.5 text-[11px] font-bold text-white" style={{ background: state.color }}>{state.label}</span>
      </div>
      <div className="text-xs text-slate-500">{project.scans_count} scan{project.scans_count === 1 ? "" : "s"}</div>
      <div className="mt-1 flex items-baseline gap-1">
        <span className="text-4xl font-extrabold tracking-tight">{done && typeof done.risk_score === "number" ? Math.round(done.risk_score) : "--"}</span>
        <span className="text-sm text-slate-400">/ 100 risk</span>
      </div>
      {spark ? <svg viewBox="0 0 200 40" width="100%" height="40" aria-hidden="true"><polyline points={spark} fill="none" stroke="#7c3aed" strokeWidth="2.2" strokeLinejoin="round" strokeLinecap="round" /></svg> : <div className="h-10" />}
      <div className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-slate-500">
        {total === null ? <span>No finished scan yet</span> : <span>{total} finding{total === 1 ? "" : "s"}</span>}
        {Object.entries(project.severity).filter(([, n]) => n).map(([level, n]) => (
          <span key={level} className="rounded-full px-2 py-0.5 font-bold text-white" style={{ background: LEVEL_COLOR[level] }}>{n} {level}</span>
        ))}
      </div>
    </div>
  );
}

function ProjectDetail({ project }) {
  const chart = trend(project.history);
  const done = project.latest_done;
  const rows = [...project.history].reverse().slice(0, 6);
  return (
    <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-soft">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <b>{project.name} · risk score over time</b>
        <span className="text-xs text-slate-400">each dot is a finished scan · lower is better · scale 0 to 100</span>
      </div>
      {!chart ? <p className="my-6 text-sm text-slate-500">No finished scan yet. <Link to={`/projects/${project.id}/scan`} className="font-semibold text-brand underline">Upload a ZIP</Link> to start the chart.</p> : (
        <>
          <svg viewBox={`0 0 ${chart.W} ${chart.H}`} width="100%" role="img" aria-label="Risk score of each finished scan">
            <defs><linearGradient id="trendfill" x1="0" x2="1"><stop offset="0%" stopColor="#4f46e5" /><stop offset="100%" stopColor="#ec4899" /></linearGradient></defs>
            {chart.ticks.map((t) => (<g key={t.label}><line x1={chart.P} x2={chart.W - 8} y1={t.y} y2={t.y} stroke="#e4e9f5" /><text x="2" y={t.y + 3} fontSize="10" fill="#94a3b8">{t.label}</text></g>))}
            {chart.dots.length > 1 && <polyline points={chart.points} fill="none" stroke="url(#trendfill)" strokeWidth="3" strokeLinejoin="round" strokeLinecap="round" />}
            {chart.dots.map((d) => (<circle key={d.id} cx={d.x} cy={d.y} r="5" fill="#fff" stroke="#7c3aed" strokeWidth="3"><title>{`Scan #${d.id}: ${Math.round(d.risk)}`}</title></circle>))}
            <text x={chart.P} y={chart.H - 6} fontSize="10" fill="#94a3b8">{shortDate(chart.first)}</text>
            <text x={chart.W - 70} y={chart.H - 6} fontSize="10" fill="#94a3b8">{shortDate(chart.last)}</text>
          </svg>
          {chart.change !== null && (
            <p className={`mt-1 text-sm font-semibold ${chart.change < 0 ? "text-emerald-600" : chart.change > 0 ? "text-rose-600" : "text-slate-500"}`}>
              {chart.change < 0 ? `Risk went down by ${Math.abs(chart.change)} points since the first scan.` : chart.change > 0 ? `Risk went up by ${chart.change} points since the first scan.` : "Risk is unchanged since the first scan."}
            </p>
          )}
        </>
      )}
      {rows.length > 0 && (
        <div className="mt-4 overflow-x-auto">
          <table className="min-w-full text-left text-sm">
            <thead className="text-xs uppercase tracking-wide text-slate-500"><tr><th className="py-2 pr-3">Scan</th><th className="pr-3">Date</th><th className="pr-3">Findings</th><th className="pr-3">Risk</th><th>Open</th></tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id} className="border-t border-slate-100">
                  <td className="py-2 pr-3 font-semibold">#{r.id}</td><td className="pr-3">{shortDate(r.created_at)}</td><td className="pr-3">{r.total_findings ?? "-"}</td>
                  <td className="pr-3">{typeof r.risk_score === "number" ? Math.round(r.risk_score) : "-"}</td>
                  <td className="space-x-3"><Link to={`/scans/${r.id}/findings`} className="font-semibold text-brand hover:underline">Findings</Link>
                    <Link to={`/scans/${r.id}/roadmap`} className="font-semibold text-brand hover:underline">Roadmap</Link><Link to={`/scans/${r.id}/reports`} className="font-semibold text-brand hover:underline">Reports</Link></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="mt-3 flex flex-wrap gap-2 text-sm">
        <Link to={`/projects/${project.id}/scan`} className="rounded-full border border-slate-300 bg-white px-4 py-1.5 font-semibold hover:border-brand hover:text-brand">Scan again</Link>
        {done && <Link to={`/scans/${done.id}/findings`} className="rounded-full border border-slate-300 bg-white px-4 py-1.5 font-semibold hover:border-brand hover:text-brand">Open findings</Link>}
        <Link to={`/projects/${project.id}/history`} className="rounded-full border border-slate-300 bg-white px-4 py-1.5 font-semibold hover:border-brand hover:text-brand">Full history</Link>
      </div>
    </div>
  );
}

// The Stego Lab at a glance: counts and measurements of the person's own runs. No keys, passphrases or messages are in this data.
function StegoBand({ stego }) {
  const none = stego.runs === 0;
  return (
    <div className="relative overflow-hidden rounded-3xl border border-slate-200 bg-white p-5 shadow-soft">
      <span className="absolute inset-x-0 top-0 h-1 bg-[linear-gradient(90deg,#7c3aed,#06b6d4,#10b981)]" />
      <div className="flex flex-wrap items-center gap-3">
        <span className="grid h-11 w-11 place-items-center rounded-xl bg-[linear-gradient(135deg,#7c3aed,#06b6d4)] text-xl text-white" aria-hidden="true">🎧</span>
        <div><b className="text-lg">Stego Lab</b><div className="text-xs text-slate-500">Hide data in audio with ML-KEM keys, then measure it</div></div>
        <div className="ml-auto flex flex-wrap gap-2 text-sm">
          <Link to="/stego/hide" className="rounded-full bg-[linear-gradient(120deg,#4f46e5,#7c3aed_45%,#ec4899)] px-4 py-1.5 font-bold text-white shadow-[0_10px_20px_-10px_rgba(124,58,237,.7)] hover:brightness-110">Hide in audio</Link>
          <Link to="/stego/decrypt" className="rounded-full border border-slate-300 bg-white px-4 py-1.5 font-semibold hover:border-brand hover:text-brand">Decrypt and measure</Link>
          <Link to="/stego/compare" className="rounded-full border border-slate-300 bg-white px-4 py-1.5 font-semibold hover:border-brand hover:text-brand">Compare 3 audios</Link>
          <Link to="/stego" className="rounded-full border border-slate-300 bg-white px-4 py-1.5 font-semibold hover:border-brand hover:text-brand">Overview</Link>
        </div>
      </div>
      {none ? <p className="mb-0 mt-3 text-sm text-slate-500">No Stego Lab runs yet. Hide a message in one of the sample clips to see the numbers here.</p> : (
        <div className="mt-4 grid gap-4 lg:grid-cols-[1fr_1.4fr]">
          <div className="grid grid-cols-2 gap-3">
            <Mini label="Hides" value={stego.hides} />
            <Mini label="Decrypts" value={stego.decrypts} />
            <Mini label="Average PSNR" value={stego.avg_psnr === null ? "n/a" : `${fmtNum(stego.avg_psnr)} dB`} />
            <Mini label="Best bit error rate" value={stego.best_ber === null ? "n/a" : fmtNum(stego.best_ber)} note="0 = every bit returned" />
          </div>
          <ul className="m-0 list-none space-y-2 p-0 text-sm">
            {stego.recent.slice(0, 4).map((r) => (
              <li key={r.id} className="flex flex-wrap items-center gap-2 border-b border-slate-100 pb-2 last:border-0">
                <span className={`h-2.5 w-2.5 rounded-full ${r.ok ? "bg-emerald-500" : "bg-rose-500"}`} title={r.ok ? "ok" : "failed"} />
                <b className="capitalize">{r.kind}</b>
                <span className="text-slate-500">{r.level ? `ML-KEM-${r.level}` : ""} {r.mode || ""}</span>
                <span className="ml-auto whitespace-nowrap text-xs text-slate-400">{r.psnr !== null ? `PSNR ${fmtNum(r.psnr)} dB · ` : ""}{fmtMs(r.ms)} · {shortDate(r.created_at)}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

function Mini({ label, value, note }) {
  return <div className="rounded-xl bg-slate-50 p-3"><div className="text-[11px] font-bold uppercase tracking-wider text-slate-500">{label}</div><div className="text-xl font-extrabold">{value}</div>{note && <div className="text-[11px] text-slate-400">{note}</div>}</div>;
}
