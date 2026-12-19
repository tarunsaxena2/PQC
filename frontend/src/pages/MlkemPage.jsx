import { useState } from "react";

import { useAuth } from "../auth.jsx";
import { ErrorBox } from "../components/StateViews.jsx";
import { formatMs, sizeRows, timingRows } from "../week4.js";

const SETS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];

export default function MlkemPage() {
  const { api } = useAuth();
  const [paramSet, setParamSet] = useState("ML-KEM-768");
  const [demo, setDemo] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function run() {
    setBusy(true);
    setError("");
    try {
      setDemo(await api.mlkemDemo(paramSet));
    } catch (err) {
      setError(err.message || "The demo failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="max-w-3xl">
      <h1 className="mb-2 text-xl font-semibold">ML-KEM live demo</h1>
      <p role="note" className="mb-4 rounded bg-amber-50 px-3 py-2 text-sm text-amber-900">
        Educational, not production. This ML-KEM (FIPS 203) is written in pure Python for learning and checked against NIST test vectors, but it is not constant-time. Use a vetted library for real systems.
      </p>
      <div className="mb-4 flex items-center gap-3 text-sm">
        <label>Parameter set <select value={paramSet} onChange={(e) => setParamSet(e.target.value)} className="ml-1 rounded border border-slate-300 px-2 py-1">
          {SETS.map((s) => <option key={s}>{s}</option>)}</select></label>
        <button type="button" onClick={run} disabled={busy} className="rounded bg-slate-900 px-3 py-1.5 text-white hover:bg-slate-700 disabled:opacity-50">
          {busy ? "Running..." : "Run KeyGen, Encaps, Decaps"}
        </button>
      </div>
      {error && <ErrorBox message={error} onRetry={run} />}
      {demo && (
        <div className="space-y-4">
          <p className={`rounded px-3 py-2 text-sm ${demo.shared_secret_match ? "bg-emerald-50 text-emerald-900" : "bg-red-50 text-red-800"}`}>
            {demo.shared_secret_match ? "Alice and Bob derived the same shared secret." : "The shared secrets differ: something is wrong."}
            {" "}{demo.tampered_ciphertext_gives_different_secret ? "A ciphertext with one flipped bit gave a different secret (implicit rejection)." : ""}
          </p>
          <div className="grid gap-4 sm:grid-cols-2">
            <table className="text-left text-sm"><caption className="mb-1 text-left font-semibold">Sizes ({demo.algorithm})</caption>
              <tbody>{sizeRows(demo).map(([label, bytes]) => <tr key={label} className="border-t border-slate-100"><td className="py-1 pr-4">{label}</td><td className="py-1 font-mono">{bytes} bytes</td></tr>)}</tbody></table>
            <table className="text-left text-sm"><caption className="mb-1 text-left font-semibold">Timings (this machine, pure Python)</caption>
              <tbody>{timingRows(demo).map(([label, ms]) => <tr key={label} className="border-t border-slate-100"><td className="py-1 pr-4">{label}</td><td className="py-1 font-mono">{formatMs(ms)}</td></tr>)}</tbody></table>
          </div>
          <table className="text-left text-sm"><caption className="mb-1 text-left font-semibold">Values (only the first bytes are shown)</caption>
            <tbody>{Object.entries(demo.preview).map(([name, v]) => <tr key={name} className="border-t border-slate-100"><td className="py-1 pr-4">{name.replaceAll("_", " ")}</td><td className="py-1 font-mono">{v.hex}</td><td className="py-1 pl-4 text-slate-500">{v.bytes} bytes</td></tr>)}</tbody></table>
          <p className="text-xs text-slate-500">{demo.warning}</p>
        </div>
      )}
    </div>
  );
}
