import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { useAuth } from "../auth.jsx";
import { ErrorBox } from "../components/StateViews.jsx";
import { MAX_ZIP_MB, isFinished, statusLabel, zipProblem } from "../findings.js";
import { pollScan } from "../poll.js";

// Drag a project ZIP here (or pick it), watch the scan run, then open the findings.
export default function NewScanPage() {
  const { projectId } = useParams();
  const { api } = useAuth();
  const [file, setFile] = useState(null);
  const [dragging, setDragging] = useState(false);
  const [error, setError] = useState("");
  const [scan, setScan] = useState(null);
  const [busy, setBusy] = useState(false);
  const stop = useRef(null); // AbortController of the running poll

  useEffect(() => () => stop.current && stop.current.abort(), []); // leaving the page stops the polling

  const choose = useCallback((picked) => {
    setScan(null);
    const problem = zipProblem(picked);
    setError(problem);
    setFile(problem ? null : picked);
  }, []);

  async function start() {
    const problem = zipProblem(file);
    if (problem) return setError(problem);
    setError("");
    setBusy(true);
    setScan(null);
    try {
      const created = await api.uploadScan(projectId, file);
      setScan(created);
      stop.current = new AbortController();
      await pollScan(api.getScan, created.id, { onUpdate: setScan, signal: stop.current.signal });
    } catch (err) {
      setError(err.message || "The upload failed.");
    } finally {
      setBusy(false);
    }
  }

  function onDrop(event) {
    event.preventDefault();
    setDragging(false);
    if (!busy && event.dataTransfer.files.length) choose(event.dataTransfer.files[0]);
  }

  const finished = isFinished(scan);
  const failed = scan && scan.status === "failed";

  return (
    <div className="max-w-2xl">
      <Link to="/projects" className="text-sm text-slate-500 hover:underline">&larr; Projects</Link>
      <h1 className="mb-4 mt-2 text-xl font-semibold">New scan</h1>

      <label
        onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
        onDragLeave={() => setDragging(false)}
        onDrop={onDrop}
        className={`flex cursor-pointer flex-col items-center rounded border-2 border-dashed p-10 text-center ${
          dragging ? "border-slate-700 bg-slate-100" : "border-slate-300 bg-white"
        }`}
      >
        <span className="font-medium">{file ? file.name : "Drop your project ZIP here"}</span>
        <span className="mt-1 text-sm text-slate-500">
          {file ? `${(file.size / 1024 / 1024).toFixed(2)} MB` : `or click to choose a file (up to ${MAX_ZIP_MB} MB)`}
        </span>
        <input
          type="file"
          name="project-zip"
          accept=".zip,application/zip"
          className="sr-only"
          disabled={busy}
          onChange={(e) => e.target.files[0] && choose(e.target.files[0])}
        />
      </label>

      {error && <div className="mt-4"><ErrorBox message={error} /></div>}

      <button
        type="button"
        onClick={start}
        disabled={!file || busy}
        className="mt-4 rounded bg-slate-900 px-4 py-2 text-white hover:bg-slate-700 disabled:opacity-50"
      >
        {busy ? "Scanning..." : "Upload and scan"}
      </button>

      {scan && (
        <div className="mt-6 rounded border border-slate-200 bg-white p-4">
          <div className="mb-2 flex justify-between text-sm">
            <span className={failed ? "font-medium text-red-700" : "font-medium"}>{statusLabel(scan)}</span>
            <span className="text-slate-500">scan #{scan.id}</span>
          </div>
          <div
            className="h-3 overflow-hidden rounded bg-slate-200"
            role="progressbar"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={scan.progress}
          >
            <div className={`h-full transition-all ${failed ? "bg-red-500" : "bg-slate-800"}`} style={{ width: `${scan.progress}%` }} />
          </div>
          {failed && <p role="alert" className="mt-3 text-sm text-red-700">{scan.error || "The scan failed. Check that the ZIP holds source code and try again."}</p>}
          {finished && scan.warning && <p className="mt-3 text-sm text-amber-800">{scan.warning}</p>}
          {scan.status === "done" && (
            <Link to={`/scans/${scan.id}/findings`} className="mt-3 inline-block rounded bg-slate-900 px-3 py-1.5 text-sm text-white hover:bg-slate-700">
              View findings
            </Link>
          )}
        </div>
      )}
    </div>
  );
}
