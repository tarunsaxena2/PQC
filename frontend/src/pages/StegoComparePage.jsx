import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";

import { useAuth } from "../auth.jsx";
import MessagePanel from "../components/stego/Message.jsx";
import { Audio, BarChart, Card, Download, Field, FilePick, GradientButton, LineChart, Notice, SoftButton, Stat, Table, Tabs, inputClass } from "../components/stego/ui.jsx";
import { fmtMs, fmtNum, groupRows, lastHide, verdictTone } from "../stego.js";

const COLORS = ["#4f46e5", "#ec4899", "#10b981"];
const WINDOWS = [10, 20, 50, 100, 200, 500];

export default function StegoComparePage() {
  const { api } = useAuth();
  const remembered = lastHide(window.sessionStorage);
  const [source, setSource] = useState(remembered ? "last" : "upload");
  const [original, setOriginal] = useState(null);
  const [stego, setStego] = useState(null);
  const [dk, setDk] = useState(null);
  const [qkd, setQkd] = useState(null);
  const [secret, setSecret] = useState(null);
  const [passphrase, setPassphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [res, setRes] = useState(null);

  const ready = passphrase && (source === "last" ? Boolean(remembered) : original && stego && dk);

  async function useDemoSecret() {
    const { blob } = await api.fetchBlob("/stego/demo-secret.wav", "secret_demo.wav");
    setSecret(new File([blob], "secret_demo.wav", { type: "audio/wav" }));
  }

  async function run() {
    setBusy(true);
    setError("");
    setRes(null);
    try {
      const f = new FormData();
      f.append("passphrase", passphrase);
      if (source === "last") f.append("from_run", remembered.run_id);
      else {
        f.append("original", original);
        f.append("stego", stego);
        f.append("dk", dk);
        if (qkd) f.append("qkd", qkd);
      }
      if (secret) f.append("secret", secret);
      setRes(await api.stegoCompare(f));
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-5">
      <Card title="Compare three audios" note="original cover, stego, and the hidden audio after extraction">
        <Tabs tabs={[["last", "My last hide"], ["upload", "Upload files"]]} value={source} onChange={setSource} />
        {source === "last" ? (
          remembered ? <p className="m-0 text-sm text-slate-600">Using the files of your last hide (ML-KEM-{remembered.settings.level}). If you hid a WAV file, the original secret audio is used too.</p>
            : <Notice tone="info">No recent hide to use. <Link to="/stego/hide" className="font-semibold underline">Hide a message first</Link> (hide a WAV file to get all three audios), or upload the files.</Notice>
        ) : (
          <div className="grid gap-3 md:grid-cols-2">
            <FilePick label="Original cover WAV" accept=".wav,audio/wav" file={original} onFile={setOriginal} required />
            <FilePick label="Stego WAV" accept=".wav,audio/wav" file={stego} onFile={setStego} required />
            <FilePick label="Secret key file (.dk.enc)" file={dk} onFile={setDk} required />
            <FilePick label="QKD key file" file={qkd} onFile={setQkd} hint="Only for the simulated-QKD mode." />
          </div>
        )}
        <div className="mt-3 grid gap-3 md:grid-cols-2">
          <div>
            <FilePick label="Original secret audio (optional)" accept=".wav,audio/wav" file={secret} onFile={setSecret} hint="If the hidden file is a WAV, give the original here to compare it with the recovered one." />
            <div className="mt-2 flex flex-wrap gap-2"><SoftButton onClick={useDemoSecret}>Use a demo tone as the secret</SoftButton><Download path="/stego/demo-secret.wav" label="Download the demo tone" filename="secret_demo.wav" /></div>
            <p className="mb-0 mt-1 text-xs text-slate-500">To use the demo tone: download it, hide it as a file on the Hide page, then come back here.</p>
          </div>
          <Field label="Passphrase"><input type="password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} autoComplete="off" className={inputClass} /></Field>
        </div>
        <div className="mt-3"><GradientButton onClick={run} disabled={busy || !ready}>{busy ? "Comparing..." : "Compare"}</GradientButton></div>
      </Card>
      {error && <Notice tone="bad">{error}</Notice>}
      {res && <Result res={res} />}
    </div>
  );
}

function Result({ res }) {
  const { api } = useAuth();
  const c = res.cards;
  const v = res.verdict;
  const file = (name) => res.files.find((f) => f.name === name);
  const [tab, setTab] = useState("a");
  return (
    <div className="space-y-5">
      <Notice tone={verdictTone(v.verdict) === "emerald" ? "ok" : verdictTone(v.verdict) === "amber" ? "warn" : "bad"}>
        {v.verdict}: {v.passed} of {v.total} objective checks passed ({v.checks.map((k) => `${k.check} ${fmtNum(k.value)}`).join(", ")}). Objective measures only: no listening test.
      </Notice>
      {res.warnings.map((w) => <Notice key={w} tone="warn">{w}</Notice>)}
      {!res.stego_unchanged && <Notice tone="bad">Extraction changed the stego file. That should never happen.</Notice>}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label="Recovered" value={`${c.recovered_bytes.toLocaleString("en-GB")} B`} note={c.recovered_is_wav ? "a WAV audio" : "not a WAV"} icon="📦" tone="indigo" />
        <Stat label="Same as the secret" value={c.same_as_secret === null ? "not known" : c.same_as_secret ? "yes" : "NO"} note="byte for byte" icon="🟰" tone={c.same_as_secret === false ? "rose" : c.same_as_secret ? "emerald" : "slate"} />
        <Stat label="PSNR" value={`${fmtNum(c.psnr_db)} dB`} note={`SNR ${fmtNum(c.snr_db)} dB, SSIM ${fmtNum(c.ssim, 6)}`} icon="🎚️" tone="cyan" />
        <Stat label="Extraction" value={fmtMs(c.extraction_ms)} note={`${fmtNum(c.changed_percent)} % of samples changed`} icon="⏱️" tone="amber" />
      </div>
      <Card title="Listen" note="the same clip in each form">
        <div className="grid gap-3 md:grid-cols-2">
          {[["cover.wav", "1 Original cover"], ["stego.wav", "2 Stego"], ["recovered.wav", "3 Recovered hidden audio"], ["secret.wav", "Original secret audio"]].filter(([n]) => file(n)).map(([n, label]) => <Audio key={n} label={label} path={file(n).url} />)}
        </div>
      </Card>
      {res.message && <MessagePanel message={res.message} differs={null} />}
      <div className="flex flex-wrap gap-2">
        <Download path={file("report.pdf").url} label="Download the PDF" filename="comparison.pdf" />
        <Download path={file("parameters.csv").url} label="Download the CSV" filename="parameters.csv" />
      </div>
      <Tabs tabs={[["a", "Cover against stego"], ...(res.rows_b.length ? [["b", "Secret against recovered"]] : []), ["c", "Properties"], ["charts", "Charts"]]} value={tab} onChange={setTab} />
      {tab === "a" && <ParamTable rows={res.rows_a} title="Original cover against stego" />}
      {tab === "b" && <ParamTable rows={res.rows_b} title="Original secret audio against recovered audio" />}
      {tab === "c" && (
        <Card title="Properties of each audio">
          <Table head={["Property", "Unit", ...res.properties.names]} rows={res.properties.rows.map((r) => [r.name, r.unit, ...r.values.map((x) => fmtNum(x))])} />
        </Card>
      )}
      {tab === "charts" && <Charts res={res} api={api} />}
    </div>
  );
}

function ParamTable({ rows, title }) {
  return (
    <Card title={title} note="every value is computed from the audio, none is typed in">
      {groupRows(rows).map(({ group, rows: items }) => (
        <div key={group} className="mb-4 last:mb-0">
          <div className="mb-1 text-xs font-bold uppercase tracking-wider text-indigo-600">{group}</div>
          <Table head={["Parameter", "Value", "Unit", "Guideline", "Result", "Meaning"]} rows={items.map((r) => [<b key="n">{r.name}</b>, fmtNum(r.value, r.name === "SSIM" || r.name === "Correlation" ? 8 : 4), r.unit, r.threshold || "", r.result ? (r.result === "PASS" || r.result === "pass" ? "pass" : <span key="f" className="font-bold text-rose-600">{r.result}</span>) : "", <span key="m" className="text-slate-500">{r.meaning}</span>])} />
        </div>
      ))}
    </Card>
  );
}

function Charts({ res, api }) {
  const ch = res.charts;
  const [start, setStart] = useState(0);
  const [ms, setMs] = useState(res.waveform.ms > 40 ? 50 : 20);
  const [wave, setWave] = useState(res.waveform);
  const first = useRef(true);
  useEffect(() => {
    if (first.current) { first.current = false; return undefined; }
    let alive = true;
    const t = setTimeout(() => api.stegoWaveform(res.compare_id, start, ms).then((w) => alive && setWave(w)).catch(() => {}), 200);
    return () => { alive = false; clearTimeout(t); };
  }, [api, res.compare_id, start, ms]);
  return (
    <div className="space-y-5">
      <Card title="1. Waveform of a short window: cover and stego" note="the two lines are almost on top of each other">
        <div className="mb-3 flex flex-wrap items-center gap-4 text-sm">
          <label className="flex items-center gap-2">Start <input type="range" min="0" max={Math.max(0, +(wave.duration_s - ms / 1000).toFixed(2))} step="0.01" value={start} onChange={(e) => setStart(Number(e.target.value))} /> {start.toFixed(2)} s</label>
          <label className="flex items-center gap-2">Window <select value={ms} onChange={(e) => setMs(Number(e.target.value))} className="rounded-lg border border-slate-300 px-2 py-1">{WINDOWS.map((w) => <option key={w} value={w}>{w} ms</option>)}</select></label>
        </div>
        <LineChart series={[{ name: "cover", color: COLORS[0], x: wave.t, y: wave.cover }, { name: "stego", color: COLORS[1], x: wave.t, y: wave.stego, dash: "3 2" }]} xLabel="time (s)" yLabel="sample value" label="Waveform of cover and stego" />
      </Card>
      <Card title="2. Largest change in each block of samples" note="how far the stego differs from the cover, over time">
        <LineChart series={[{ name: "largest change (steps)", color: COLORS[0], x: ch.change_per_block.t, y: ch.change_per_block.max_change }]} xLabel="time (s)" yLabel="steps" />
      </Card>
      <Card title="3. Histogram of the sample differences" note="the values -20 to 20">
        <BarChart x={ch.difference_histogram.value} series={[{ name: "samples", color: COLORS[1], y: ch.difference_histogram.count }]} xLabel="stego minus cover" yLabel="count" label="Histogram of sample differences" />
      </Card>
      <Card title="4. Signal-to-noise ratio over time" note="dashed line: the 20 dB guideline">
        <LineChart series={[{ name: "SNR (dB)", color: COLORS[2], x: ch.frame_snr.t, y: ch.frame_snr.snr_db }]} hLines={[{ y: ch.frame_snr.guideline_db, label: "20 dB guideline" }]} xLabel="time (s)" yLabel="dB" />
      </Card>
      <Card title="5. Spectrum of each audio" note="level against frequency">
        <LineChart series={ch.spectra.map((s, i) => ({ name: s.name, color: COLORS[i % 3], x: s.freq, y: s.level_db }))} xLabel="frequency (Hz)" yLabel="dB" />
      </Card>
      {ch.recovered_waveform && (
        <Card title="Recovered hidden audio" note="the audio that was hidden, after extraction">
          <LineChart series={[{ name: "recovered", color: COLORS[2], x: ch.recovered_waveform.t, y: ch.recovered_waveform.value }]} xLabel="time (s)" yLabel="sample value" />
        </Card>
      )}
    </div>
  );
}
