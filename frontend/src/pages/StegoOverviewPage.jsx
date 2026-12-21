import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { useAuth } from "../auth.jsx";
import { Card, Mono, Notice, Stat, Table } from "../components/stego/ui.jsx";
import { ErrorBox, Loading } from "../components/StateViews.jsx";
import { fmtMs, fmtNum } from "../stego.js";

const STEPS = [
  ["📤", "Hide", "/stego/hide", "Pick a WAV and a message or file. ML-KEM keys are made, the data is encrypted and placed in the audio. You download the stego WAV and the receiver's key file."],
  ["🔓", "Decrypt and measure", "/stego/decrypt", "Give the stego WAV and the key file. The message comes back, and the quality, the bit errors, the keys and the security tests are shown, with a PDF report."],
  ["📊", "Compare 3 audios", "/stego/compare", "Original cover, stego and the recovered hidden audio side by side: 19 computed parameters per pair, five charts, a CSV and a PDF."],
];

export default function StegoOverviewPage() {
  const { api } = useAuth();
  const [info, setInfo] = useState(null);
  const [history, setHistory] = useState([]);
  const [error, setError] = useState("");

  useEffect(() => {
    let alive = true;
    api.stegoOverview().then((o) => alive && setInfo(o)).catch((e) => alive && setError(e.message));
    api.stegoHistory().then((h) => alive && setHistory(h)).catch(() => {});
    return () => { alive = false; };
  }, [api]);

  if (error) return <ErrorBox message={error} />;
  if (!info) return <Loading text="Reading this machine..." />;
  return (
    <div className="space-y-5">
      <Card title="Hide a file in audio, protected by ML-KEM">
        <p className="m-0 text-slate-600">Audio steganography with post-quantum keys: the message is encrypted with keys from an ML-KEM key exchange (FIPS 203) and then hidden in a WAV file by a transform-domain method (DCT + QIM). This is the project's second part, brought into this dashboard.</p>
      </Card>
      {info.warning && <Notice tone="warn">{info.warning} The measurements of quality and bit errors are still correct; only speed figures are affected.</Notice>}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label="Python" value={info.python} note={info.system} icon="🐍" tone="cyan" />
        <Stat label="ML-KEM back-end" value={info.is_liboqs ? "liboqs" : "not liboqs"} note={info.is_liboqs ? "headline results" : "fallback implementation"} icon="🔑" tone={info.is_liboqs ? "emerald" : "amber"} />
        <Stat label="Signature" value={info.signing.available ? "ML-DSA-65" : "unavailable"} note={info.signing.available ? `${info.signing.signature_bytes} bytes` : info.signing.reason} icon="✍️" tone={info.signing.available ? "indigo" : "slate"} />
        <Stat label="Sample clips" value={info.carriers} note={`up to ${info.max_mb} MB per upload`} icon="🎵" tone="pink" />
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        {STEPS.map(([icon, title, to, text]) => (
          <Link key={to} to={to} className="group rounded-2xl border border-slate-200 bg-white p-5 shadow-soft transition hover:-translate-y-1 hover:shadow-card">
            <div className="mb-2 flex items-center gap-2 text-lg font-extrabold"><span aria-hidden="true">{icon}</span>{title}<span className="ml-auto text-brand transition group-hover:translate-x-1">→</span></div>
            <p className="m-0 text-sm text-slate-600">{text}</p>
          </Link>
        ))}
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="How it works"><dl className="m-0 space-y-3 text-sm">
          <div><dt className="font-bold">Hide</dt><dd className="m-0 text-slate-600">{info.steps.hide}</dd></div>
          <div><dt className="font-bold">Extract</dt><dd className="m-0 text-slate-600">{info.steps.extract}</dd></div>
        </dl></Card>
        <Card title="ML-KEM back-ends on this machine" note="auto picks the first that works">
          <Table head={["Back-end", "Available"]} rows={info.backends.map((b) => [<Mono key="n">{b.name}</Mono>, b.available ? "yes" : "no"])} />
          <p className="mb-0 mt-2 text-xs text-slate-500">{info.headline}</p>
        </Card>
      </div>

      <Card title="What is in the Stego Lab" note="every feature of the original project's dashboard">
        <Table head={["Area", "Feature", "Where in this app"]} rows={info.features.map((f) => [f.area, f.what, f.where])} />
      </Card>

      <Card title="Recent Stego Lab runs" note="numbers only: no keys, passphrases or messages are kept in this list">
        {history.length === 0 ? <p className="m-0 text-sm text-slate-500">Nothing yet. <Link to="/stego/hide" className="font-semibold text-brand underline">Hide your first message</Link>.</p> : (
          <Table head={["When", "Action", "Level", "Mode", "Back-end", "Result", "PSNR", "Bit error rate", "Time"]}
            rows={history.map((r) => [new Date(r.created_at.endsWith("Z") ? r.created_at : `${r.created_at}Z`).toLocaleString("en-GB"), r.kind, r.level ? `ML-KEM-${r.level}` : "-", r.mode || "-", r.backend || "-",
              r.ok ? "ok" : <span key="f" title={r.note || ""} className="text-rose-600">failed</span>, r.psnr === null ? "-" : `${fmtNum(r.psnr)} dB`, r.ber === null ? "-" : fmtNum(r.ber), fmtMs(r.ms)])} />
        )}
      </Card>
      <p className="text-xs text-slate-500">Files you hide or decrypt stay on the server for {info.ttl_minutes} minutes so the pages can measure them, then they are deleted. The passphrase is never stored.</p>
    </div>
  );
}
