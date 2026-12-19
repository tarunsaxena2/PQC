import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { useAuth } from "../auth.jsx";
import { ErrorBox, Loading } from "../components/StateViews.jsx";
import { saveBlob } from "../migrate.js";

const REPORTS = [
  { kind: "cbom", title: "CBOM (CycloneDX 1.6, JSON)", text: "A cryptographic bill of materials: one asset per algorithm, with where it is used, the quantum risk and the recommended replacement. Machine readable.", button: "Download CBOM JSON" },
  { kind: "pdf", title: "Manager report (PDF)", text: "Summary, the 10 highest risks, the phased roadmap, assumptions and limitations. For people who will not open the tool.", button: "Download PDF report" },
];

export default function ReportsPage() {
  const { scanId } = useParams();
  const { api } = useAuth();
  const [scan, setScan] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");

  const load = useCallback(async () => {
    setError("");
    try {
      setScan(await api.getScan(scanId));
    } catch (err) {
      setError(err.status === 404 ? "This scan does not exist or is not yours." : err.message || "Could not load the scan.");
    }
  }, [api, scanId]);

  useEffect(() => { load(); }, [load]);

  async function download(kind) {
    setBusy(kind);
    setError("");
    try {
      const { blob, filename } = await api.downloadReport(scanId, kind);
      saveBlob(blob, filename);
    } catch (err) {
      setError(err.message || "The download failed.");
    } finally {
      setBusy("");
    }
  }

  const ready = scan && scan.status === "done";
  return (
    <div className="max-w-3xl">
      <Link to={`/scans/${scanId}/findings`} className="text-sm text-slate-500 hover:underline">&larr; Findings</Link>
      <h1 className="mb-4 mt-2 text-xl font-semibold">Reports: scan #{scanId}</h1>
      {error && <ErrorBox message={error} onRetry={load} />}
      {!error && scan === null && <Loading />}
      {scan && !ready && <p className="mb-3 text-sm text-amber-800">This scan is {scan.status}. Reports are ready when it is done.</p>}
      <div className="space-y-3">
        {REPORTS.map((r) => (
          <section key={r.kind} className="rounded border border-slate-200 bg-white p-4">
            <h2 className="font-semibold">{r.title}</h2>
            <p className="mb-3 text-sm text-slate-600">{r.text}</p>
            <button type="button" disabled={!ready || busy !== ""} onClick={() => download(r.kind)}
              className="rounded bg-slate-900 px-3 py-1.5 text-sm text-white hover:bg-slate-700 disabled:opacity-50">
              {busy === r.kind ? "Preparing..." : r.button}
            </button>
          </section>
        ))}
      </div>
      <p className="mt-4 text-sm text-slate-500">Both files come from static analysis of the uploaded code. Static analysis is not sound: a missing finding is not proof that no weak cryptography exists.</p>
      <Link to={`/scans/${scanId}/roadmap`} className="mt-3 inline-block text-sm underline">See the migration roadmap</Link>
    </div>
  );
}
