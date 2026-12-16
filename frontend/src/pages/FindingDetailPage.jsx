import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { useAuth } from "../auth.jsx";
import RiskBadge from "../components/RiskBadge.jsx";
import { ErrorBox, Loading } from "../components/StateViews.jsx";

// One finding: where it is, the code around it, where the key is made and used, and what to replace it with.
export default function FindingDetailPage() {
  const { findingId } = useParams();
  const { api } = useAuth();
  const [finding, setFinding] = useState(null);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    setError("");
    setFinding(null);
    try {
      setFinding(await api.getFinding(findingId));
    } catch (err) {
      setError(err.status === 404 ? "This finding does not exist or is not yours." : err.message || "Could not load the finding.");
    }
  }, [api, findingId]);

  useEffect(() => { load(); }, [load]);

  if (error) return <ErrorBox message={error} onRetry={load} />;
  if (!finding) return <Loading text="Loading finding..." />;

  const ctx = finding.context;
  return (
    <div className="max-w-4xl">
      <Link to={`/scans/${finding.scan_id}/findings`} className="text-sm text-slate-500 hover:underline">&larr; All findings</Link>
      <h1 className="mb-1 mt-2 font-mono text-lg font-semibold">{finding.file}:{finding.line}</h1>
      <div className="mb-4 flex flex-wrap items-center gap-3 text-sm">
        <span className="font-medium">{finding.algo}</span>
        <RiskBadge severity={finding.severity} risk={finding.risk} />
        {finding.hndl_flag && <span className="rounded bg-purple-100 px-2 py-0.5 text-xs font-medium text-purple-800">HNDL: harvest now, decrypt later</span>}
        <span className="font-mono text-xs text-slate-500">{finding.rule_id}</span>
        {finding.usage_purpose && <span className="text-slate-500">use: {finding.usage_purpose}</span>}
      </div>

      <h2 className="mb-1 font-semibold">Code</h2>
      {ctx ? (
        <pre className="mb-6 overflow-x-auto rounded border border-slate-200 bg-slate-900 py-2 text-sm text-slate-100">
          {ctx.lines.map((text, i) => {
            const number = ctx.start_line + i;
            const hit = number === ctx.highlight_line;
            return (
              <div key={number} className={`flex px-3 ${hit ? "bg-yellow-500/25" : ""}`} aria-current={hit ? "true" : undefined}>
                <span className="mr-4 w-8 shrink-0 select-none text-right text-slate-500">{number}</span>
                <code className="whitespace-pre">{text || " "}</code>
              </div>
            );
          })}
        </pre>
      ) : (
        <p className="mb-6 rounded bg-slate-100 px-3 py-2 text-sm text-slate-600">
          The source file is not available any more, so no code is shown.{finding.snippet ? <> The scanner saw: <code>{finding.snippet}</code></> : null}
        </p>
      )}

      <h2 className="mb-1 font-semibold">Where the key is made and used</h2>
      <ol className="mb-1 space-y-2">
        {finding.chain.map((step, i) => (
          <li key={`${step.line}-${i}`} className="flex gap-3 rounded border border-slate-200 bg-white px-3 py-2 text-sm">
            <span className={`h-fit rounded px-2 py-0.5 text-xs font-medium ${step.kind === "source" ? "bg-blue-100 text-blue-800" : "bg-rose-100 text-rose-800"}`}>
              {step.kind === "source" ? "Source" : "Sink"}
            </span>
            <span><span className="font-mono">{step.file}:{step.line}</span><br /><span className="text-slate-600">{step.note}</span></span>
          </li>
        ))}
      </ol>
      <p className="mb-6 text-xs text-slate-500">Same file, matched by position. This is static analysis and does not follow variables, so treat it as a guide.</p>

      <h2 className="mb-1 font-semibold">Recommended replacement</h2>
      <p className="rounded border border-emerald-200 bg-emerald-50 px-3 py-2 text-sm text-emerald-900">{finding.recommendation || "No recommendation is available for this rule."}</p>
    </div>
  );
}
