import { useState } from "react";
import { Link } from "react-router-dom";

import { useAuth } from "../auth.jsx";
import MessagePanel from "../components/stego/Message.jsx";
import { BarChart, Card, Download, Field, FilePick, GradientButton, KeyTable, Mono, Notice, SoftButton, Stat, StageBars, Table, Tabs, inputClass } from "../components/stego/ui.jsx";
import { fmtMs, fmtNum, fmtPercent, hideFile, lastHide, shortHex, verdictTone } from "../stego.js";

// What each measured number means, in plain words (the original dashboard's explanations).
const INFO = {
  MSE: "Mean squared difference between original and stego samples. 0 means identical.",
  RMSE: "Square root of the MSE, in sample steps (LSB).",
  PSNR_dB: "Peak signal-to-noise ratio against full scale. Higher is better; 40 dB or more is the guideline here.",
  SNR_dB: "Signal power against the power of the change. 20 dB or more is the guideline here.",
  segmental_SNR_dB: "SNR averaged over short frames: shows whether the change is spread evenly.",
  SSIM: "Structural similarity of the waveforms. 1 means identical; 0.99 or more is the guideline here.",
  CC: "Correlation between original and stego. 1 means identical.",
};

export default function StegoDecryptPage() {
  const { api } = useAuth();
  const remembered = lastHide(window.sessionStorage);
  const [source, setSource] = useState(remembered ? "last" : "upload");
  const [stego, setStego] = useState(null);
  const [dk, setDk] = useState(null);
  const [qkd, setQkd] = useState(null);
  const [passphrase, setPassphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [res, setRes] = useState(null);
  const [tab, setTab] = useState("params");

  const ready = passphrase && (source === "last" ? Boolean(remembered) : stego && dk);

  async function run() {
    setBusy(true);
    setError(null);
    setRes(null);
    try {
      const f = new FormData();
      f.append("passphrase", passphrase);
      if (source === "last") {
        for (const [field, name] of [["stego", "stego.wav"], ["dk", "receiver.dk.enc"], ["qkd", "qkd_sim.key"]]) {
          const file = hideFile(remembered, name);
          if (file) f.append(field, (await api.fetchBlob(file.url)).blob, name);
        }
      } else {
        f.append("stego", stego);
        f.append("dk", dk);
        if (qkd) f.append("qkd", qkd);
      }
      setRes(await api.stegoDecrypt(f));
      setTab("params");
    } catch (e) {
      setError({ message: e.message, trace: e.payload && e.payload.trace });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-5">
      <Card title="Decrypt a stego file and measure it">
        <Tabs tabs={[["last", "Files from my last hide"], ["upload", "Upload files"]]} value={source} onChange={setSource} />
        {source === "last" ? (
          remembered ? <p className="m-0 text-sm text-slate-600">Using the stego file and key file from your last hide (ML-KEM-{remembered.settings.level}, {remembered.settings.mode}). They stay on the server for a few minutes.</p>
            : <Notice tone="info">No recent hide to use. <Link to="/stego/hide" className="font-semibold underline">Hide a message first</Link>, or upload the files.</Notice>
        ) : (
          <div className="grid gap-3 md:grid-cols-3">
            <FilePick label="Stego WAV" accept=".wav,audio/wav" file={stego} onFile={setStego} required />
            <FilePick label="Secret key file (.dk.enc)" file={dk} onFile={setDk} required />
            <FilePick label="QKD key file" file={qkd} onFile={setQkd} hint="Only for the simulated-QKD mode." />
          </div>
        )}
        <div className="mt-3 max-w-md"><Field label="Passphrase"><input type="password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} autoComplete="off" className={inputClass} /></Field></div>
        <div className="mt-3"><GradientButton onClick={run} disabled={busy || !ready}>{busy ? "Decrypting and measuring..." : "Decrypt and measure"}</GradientButton></div>
      </Card>

      {error && <ErrorPanel error={error} />}
      {res && <Result res={res} tab={tab} setTab={setTab} />}
    </div>
  );
}

function ErrorPanel({ error }) {
  const h = error.trace && error.trace.header;
  return (
    <div className="space-y-3">
      <Notice tone="bad">{error.message}</Notice>
      {h && <Card title="What was read before it failed"><Table head={["Item", "Value"]} rows={Object.entries(h).map(([k, v]) => [k.replaceAll("_", " "), String(v)])} /><p className="mb-0 mt-2 text-xs text-slate-500">No key was derived. A wrong passphrase or the wrong key file stops here.</p></Card>}
    </div>
  );
}

function Result({ res, tab, setTab }) {
  const q = res.quality;
  const imp = res.imperceptibility;
  const ber = res.ber.embedded;
  return (
    <div className="space-y-5">
      <Notice tone={res.backend.is_liboqs ? "info" : "warn"}>{res.backend.banner}</Notice>
      {!res.found_original && <Notice tone="info">This stego file was not hidden by your account in the last {res.expires_in_minutes} minutes, so the original cover is not known. The message is decrypted, but the measures that need the original (quality, bit errors, steganalysis) are not available. Use the files from a hide made here to see them.</Notice>}
      {!res.unchanged && <Notice tone="bad">Extraction changed the stego file. That should never happen.</Notice>}
      <MessagePanel message={res.message} differs={res.message_differs} />
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label="Recovered" value={`${res.message.bytes.toLocaleString("en-GB")} B`} note={`${res.header.cipher}, ML-KEM-${res.header.level}`} icon="📦" tone="indigo" />
        <Stat label="PSNR" value={q ? `${fmtNum(q.PSNR_dB)} dB` : "n/a"} note="cover against stego" icon="🎚️" tone="cyan" />
        <Stat label="Embedded bit errors" value={ber ? `${ber.wrong} of ${ber.total}` : "n/a"} note={ber ? fmtPercent(ber.rate) : "needs the original"} icon="🧮" tone={ber && ber.wrong === 0 ? "emerald" : "amber"} />
        <Stat label="Imperceptibility" value={imp ? imp.verdict : "n/a"} note={imp ? `${imp.passed} of ${imp.total} checks` : "needs the original"} icon="👂" tone={imp ? verdictTone(imp.verdict) : "slate"} />
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <Download path={res.report_url} label="Download the PDF report" filename="stego_report.pdf" />
        <span className="text-xs text-slate-500">The report has the numbers on this page. It has no message, passphrase or key.</span>
      </div>
      <Tabs tabs={[["params", "Measured parameters"], ["time", "Time"], ["keys", "Keys"], ["security", "Security tests"]]} value={tab} onChange={setTab} />
      {tab === "params" && <Params res={res} />}
      {tab === "time" && (
        <div className="grid gap-5 lg:grid-cols-2">
          <Card title="Hide" note={res.found_original ? "measured when it was hidden" : ""}>{res.found_original ? <StageBars times={res.times.hide} title="Hide" /> : <p className="m-0 text-sm text-slate-500">Not known: this file was not hidden here.</p>}</Card>
          <Card title="Extract"><StageBars times={res.times.extract} title="Extract" /></Card>
        </div>
      )}
      {tab === "keys" && <Keys res={res} />}
      {tab === "security" && <Security res={res} />}
    </div>
  );
}

function Params({ res }) {
  const q = res.quality;
  const tiles = q ? [["MSE", q.MSE, "MSE"], ["RMSE", q.RMSE, "RMSE"], ["PSNR (dB)", q.PSNR_dB, "PSNR_dB"], ["SNR (dB)", q.SNR_dB, "SNR_dB"], ["Segmental SNR (dB)", q.segmental_SNR_dB, "segmental_SNR_dB"],
    ["SSIM", q.SSIM, "SSIM", 8], ["Correlation", q.CC, "CC", 8]] : [];
  return (
    <div className="space-y-5">
      {q && (
        <Card title="Cover against stego" note={`${q.total_samples.toLocaleString("en-GB")} samples`}>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {tiles.map(([label, v, key, d]) => <div key={key} className="rounded-xl border border-slate-200 p-3"><div className="text-xs font-bold uppercase text-slate-500">{label}</div><div className="text-xl font-extrabold">{fmtNum(v, d || 2)}</div><div className="mt-1 text-xs text-slate-500">{INFO[key]}</div></div>)}
            <div className="rounded-xl border border-slate-200 p-3"><div className="text-xs font-bold uppercase text-slate-500">Changed samples</div><div className="text-xl font-extrabold">{fmtNum(q.changed_percent)} %</div><div className="mt-1 text-xs text-slate-500">{q.changed_samples.toLocaleString("en-GB")} of {q.total_samples.toLocaleString("en-GB")}; the largest change is {q.max_abs_diff} steps.</div></div>
          </div>
        </Card>
      )}
      <div className="grid gap-5 lg:grid-cols-2">
        <Card title="Bit errors">
          <Table head={["Measure", "Value", "Meaning"]} rows={[
            ["Embedded bits", res.ber.embedded ? `${res.ber.embedded.wrong} of ${res.ber.embedded.total} wrong (${fmtPercent(res.ber.embedded.rate)})` : "not available", "Share of the bits placed in the audio that were read back wrongly. 0 means every bit came back."],
            ["Message", res.ber.message === null ? "not available" : fmtPercent(res.ber.message), "Share of message bits that differ after decryption."],
          ]} />
        </Card>
        <Card title="Simulated QKD error rate (BB84)" note={`channel error ${fmtPercent(res.qber.channel_error)} assumed`}>
          <Table head={["Case", "QBER", "Sessions", "Aborted"]} rows={[
            ["No eavesdropper", fmtPercent(res.qber.simulation.qber_mean), res.qber.simulation.sessions, String(res.qber.simulation.aborted)],
            ["With an eavesdropper", fmtPercent(res.qber.eavesdropper.qber_mean), res.qber.eavesdropper.sessions, String(res.qber.eavesdropper.aborted)],
          ]} />
          <p className="mb-0 mt-2 text-xs text-slate-500">A software simulation of a quantum channel. It describes a simulated channel, not this audio file, and is not quantum security.</p>
        </Card>
      </div>
      <Card title="Avalanche test" note="flip one input bit, count how many output bits change; about 50 % is ideal">
        <Table head={["Test", "Mean change", "Std. deviation", "Trials", ""]} rows={res.avalanche.map((a) => [a.test, `${a.mean_percent.toFixed(2)} %`, a.sd.toFixed(2), a.trials,
          <span key="b" className="block h-2 w-32 overflow-hidden rounded-full bg-slate-100"><span className="block h-full rounded-full bg-[linear-gradient(90deg,#06b6d4,#4f46e5)]" style={{ width: `${Math.min(100, a.mean_percent * 2)}%` }} /></span>])} />
        <p className="mb-0 mt-2 text-xs text-slate-500">In AES-CBC the blocks before the flipped bit do not change, so the first test averages below 50 %.</p>
      </Card>
      {res.imperceptibility && (
        <Card title="Imperceptibility checks" note="objective measures only: no listening test">
          <Notice tone={verdictTone(res.imperceptibility.verdict) === "emerald" ? "ok" : "warn"}>{res.imperceptibility.verdict}: {res.imperceptibility.passed} of {res.imperceptibility.total} checks passed.</Notice>
          <div className="mt-3"><Table head={["Check", "Measured", "Minimum", "Result"]} rows={res.imperceptibility.checks.map((c) => [c.check, fmtNum(c.value, c.check.includes("SSIM") ? 8 : 2), c.minimum, c.pass ? "pass" : <span key="f" className="font-bold text-rose-600">fail</span>])} /></div>
        </Card>
      )}
    </div>
  );
}

function Keys({ res }) {
  const s = res.sender_trace;
  const r = res.trace;
  const same = (a, b) => (a === b ? "✓ same" : <span className="font-bold text-rose-600">✗ different</span>);
  return (
    <div className="space-y-5">
      <Card title="Receiver" note="what was read and derived here">
        <Table head={["Item", "Value"]} rows={[["Header", `ML-KEM-${r.header.level}, ${r.header.mode}, ${r.header.cipher}`], ["Header in audio", `${r.header.header_bytes} B`], ["Body in audio", `${r.header.body_bytes} B`],
          ["KEM ciphertext", <span key="c">{r.header.ct_len} B, fingerprint <Mono>{r.header.ct_fp}</Mono></span>], ["Shared secret fingerprint", <Mono key="s">{r.ss_fp}</Mono>], ["Integrity (MAC / tag)", r.mac_checked ? "checked and correct" : "not checked"]]} />
        <div className="mt-3"><KeyTable keys={r.keys} /></div>
      </Card>
      {s ? (
        <Card title="Sender and receiver agree" note="fingerprints from the hide of this file">
          <Table head={["Item", "Sender", "Receiver", ""]} rows={[
            ["KEM ciphertext", <Mono key="a">{s.ct_fp}</Mono>, <Mono key="b">{r.header.ct_fp}</Mono>, same(s.ct_fp, r.header.ct_fp)],
            ["Shared secret", <Mono key="a">{s.ss_fp}</Mono>, <Mono key="b">{r.ss_fp}</Mono>, same(s.ss_fp, r.ss_fp)],
            ...s.keys.map((k, i) => [k[0], <Mono key="a">{k[4]}</Mono>, <Mono key="b">{r.keys[i] ? r.keys[i][4] : ""}</Mono>, same(k[4], r.keys[i] && r.keys[i][4])]),
          ]} />
          <p className="mb-0 mt-2 text-xs text-slate-500">Receiver public key <Mono>{shortHex(s.ek_fp, 16)}</Mono>; secret key file <Mono>{shortHex(s.dk_fp, 16)}</Mono>. Fingerprints are short hashes: they show two sides hold the same value without showing it.</p>
        </Card>
      ) : <Notice tone="info">The sender's side is only known for files hidden by this account in the last few minutes.</Notice>}
    </div>
  );
}

function Security({ res }) {
  const { api } = useAuth();
  const st = res.steganalysis;
  const [sig, setSig] = useState(null);
  const [vk, setVk] = useState(null);
  const [out, setOut] = useState(null);
  const [err, setErr] = useState("");
  async function verify() {
    setErr("");
    try {
      const f = new FormData();
      f.append("decrypt_id", res.decrypt_id);
      f.append("signature", sig);
      f.append("vk", vk);
      setOut(await api.stegoVerify(f));
    } catch (e) {
      setErr(e.message);
    }
  }
  const sg = out || res.signature;
  return (
    <div className="space-y-5">
      <Card title="Steganalysis check" note="can a statistical test tell the stego file from the original?">
        {st ? (
          <>
            <Table head={["Region", "Statistic", "Chi-square", "p-value", "Effect size (Cramér's V)"]} rows={st.rows.map((r) => [r.Region, r.Statistic, fmtNum(r["Chi-square"], 1), r["p-value"] < 0.001 ? "< 0.001" : fmtNum(r["p-value"]), fmtNum(r["Cramer's V"], 3)])} />
            <Notice tone={st.significant.length ? "warn" : "ok"}>{st.significant.length ? `${st.significant.length} of ${st.rows.length} tests give p < 0.05: this test can tell the stego file from the original here. A cover that is hard to tell apart is a goal, not a proven property.` : "No test is significant at p < 0.05."}</Notice>
            {st.histogram && <div className="mt-4"><div className="mb-1 text-sm font-semibold">Distance of the samples from the embedding grid: original against stego</div>
              <BarChart x={st.histogram.x} series={[{ name: "original", color: "#4f46e5", y: st.histogram.original }, { name: "stego", color: "#ec4899", y: st.histogram.stego }]} xLabel="offset from the step grid" yLabel="share" label="Histogram of the offset from the step grid" /></div>}
          </>
        ) : <p className="m-0 text-sm text-slate-500">Needs the original cover, so it is only available for files hidden by this account in the last few minutes.</p>}
      </Card>
      <Card title="Sender signature">
        {sg && sg.available === false && <Notice tone="info">Signatures are not available on this machine: {sg.reason}. Without one, decrypting does not prove who sent the file.</Notice>}
        {sg && sg.available && sg.valid === true && <Notice tone="ok">The signature is valid for this exact file ({fmtMs(sg.ms)}), key fingerprint <Mono>{sg.fingerprint}</Mono>.{sg.tampered_accepted ? " WARNING: a one-bit-changed copy was also accepted." : " A copy with one bit changed is rejected."}</Notice>}
        {sg && sg.available && sg.valid === false && <Notice tone="bad">The signature does NOT match this file. It was changed, or it was not signed with this key.</Notice>}
        {sg && sg.available && sg.checked === false && <Notice tone="info">{sg.reason}</Notice>}
        {res.signature.available !== false && (
          <div className="mt-3 grid gap-3 md:grid-cols-3">
            <FilePick label="Signature (.sig)" file={sig} onFile={setSig} />
            <FilePick label="Sender key (.vk)" file={vk} onFile={setVk} />
            <div className="flex items-end"><SoftButton onClick={verify} disabled={!sig || !vk}>Check the signature</SoftButton></div>
          </div>
        )}
        {err && <div className="mt-2"><Notice tone="bad">{err}</Notice></div>}
      </Card>
    </div>
  );
}
