import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { useAuth } from "../auth.jsx";
import { Audio, Card, Download, Field, FilePick, GradientButton, KeyTable, Mono, Notice, SoftButton, Stat, StageBars, Table, Tabs, inputClass } from "../components/stego/ui.jsx";
import { LEVELS, MODES, MODE_LABELS, fmtBytes, fmtMs, forgetHide, modeAllowed, rememberHide, shortHex } from "../stego.js";

export default function StegoHidePage() {
  const { api } = useAuth();
  const [clips, setClips] = useState([]);
  const [carrierMode, setCarrierMode] = useState("sample");
  const [clip, setClip] = useState("");
  const [carrierFile, setCarrierFile] = useState(null);
  const [textMode, setTextMode] = useState("text");
  const [text, setText] = useState("");
  const [secretFile, setSecretFile] = useState(null);
  const [level, setLevel] = useState(768);
  const [mode, setMode] = useState("pqc");
  const [gcm, setGcm] = useState(false);
  const [passphrase, setPassphrase] = useState("");
  const [showPass, setShowPass] = useState(false);
  const [room, setRoom] = useState(null);
  const [roomError, setRoomError] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const [tab, setTab] = useState("files");

  useEffect(() => {
    let alive = true;
    api.stegoCarriers().then((c) => { if (alive) { setClips(c); if (c.length) setClip((cur) => cur || c[0].name); } }).catch((e) => alive && setError(e.message));
    return () => { alive = false; };
  }, [api]);

  const settingsForm = () => {
    const f = new FormData();
    f.append("level", level);
    f.append("mode", mode);
    f.append("gcm", gcm);
    if (carrierMode === "sample") f.append("carrier_name", clip); else if (carrierFile) f.append("carrier", carrierFile);
    return f;
  };
  const haveCarrier = carrierMode === "sample" ? Boolean(clip) : Boolean(carrierFile);

  // How much room the chosen audio has with the chosen settings.
  useEffect(() => {
    if (!haveCarrier) { setRoom(null); return undefined; }
    let alive = true;
    const timer = setTimeout(() => {
      api.stegoCapacity(settingsForm()).then((r) => { if (alive) { setRoom(r.room_bytes); setRoomError(""); } }).catch((e) => { if (alive) { setRoom(null); setRoomError(e.message); } });
    }, 250);
    return () => { alive = false; clearTimeout(timer); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api, carrierMode, clip, carrierFile, level, mode, gcm]);

  const messageBytes = useMemo(() => (textMode === "text" ? new TextEncoder().encode(text).length : secretFile ? secretFile.size : 0), [textMode, text, secretFile]);
  const tooBig = room !== null && messageBytes > room;
  const problem = !haveCarrier ? "Choose a clip or a WAV file." : !messageBytes ? "Type a message or choose a file to hide." : passphrase.length < 8 ? "The passphrase needs at least 8 characters." : tooBig ? "The message is larger than the room in this audio." : "";

  function onLevel(v) {
    setLevel(Number(v));
    if (!modeAllowed(v, mode)) setMode("pqc");
  }

  async function run() {
    setBusy(true);
    setError("");
    setResult(null);
    const f = settingsForm();
    f.append("passphrase", passphrase);
    if (textMode === "text") f.append("message_text", text); else f.append("file", secretFile);
    try {
      const out = await api.stegoHide(f);
      setResult(out);
      setTab("files");
      rememberHide(window.sessionStorage, out);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  async function discard() {
    try { await api.stegoDelete("hide", result.run_id); } catch { /* already gone */ }
    forgetHide(window.sessionStorage);
    setResult(null);
  }

  const clipInfo = clips.find((c) => c.name === clip);
  return (
    <div className="space-y-5">
      <div className="grid gap-5 lg:grid-cols-2">
        <div className="space-y-5">
          <Card title="1. Audio to hide in" note="16-bit mono WAV">
            <Tabs tabs={[["sample", "Sample clip"], ["upload", "Upload a WAV"]]} value={carrierMode} onChange={setCarrierMode} />
            {carrierMode === "sample" ? (
              <div className="space-y-3">
                <Field label="Clip"><select value={clip} onChange={(e) => setClip(e.target.value)} className={inputClass}>{clips.map((c) => <option key={c.name} value={c.name}>{c.name} ({c.seconds} s)</option>)}</select></Field>
                {clip && <Audio label={`Listen: ${clip}`} path={`/stego/carriers/${clip}/audio`} />}
                {clipInfo && <p className="m-0 text-xs text-slate-500">{clipInfo.samples.toLocaleString("en-GB")} samples at {clipInfo.rate} Hz, {fmtBytes(clipInfo.bytes)}.</p>}
              </div>
            ) : <FilePick label="WAV file" accept=".wav,audio/wav" file={carrierFile} onFile={setCarrierFile} hint="16-bit mono PCM, up to 10 MB. Other audio formats must be converted first." />}
            <div className="mt-3 text-sm">{roomError ? <Notice tone="bad">{roomError}</Notice> : room !== null ? <>Room for a message with these settings: <b>{fmtBytes(room)}</b></> : null}</div>
          </Card>

          <Card title="2. What to hide">
            <Tabs tabs={[["text", "Text"], ["file", "File"]]} value={textMode} onChange={setTextMode} />
            {textMode === "text" ? (
              <Field label="Message"><textarea rows={5} value={text} onChange={(e) => setText(e.target.value)} className={inputClass} placeholder="Type the message to hide" /></Field>
            ) : <FilePick label="File to hide" file={secretFile} onFile={setSecretFile} hint="Any file: text, image, PDF, or a WAV (the Compare page can then measure the recovered audio)." />}
            <p className={`mb-0 mt-2 text-sm ${tooBig ? "font-semibold text-rose-600" : "text-slate-500"}`}>{fmtBytes(messageBytes)}{room !== null ? ` of ${fmtBytes(room)} available` : ""}</p>
          </Card>

          <Card title="3. Keys and passphrase">
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="ML-KEM level" hint="Bigger levels have bigger keys and leave less room."><select value={level} onChange={(e) => onLevel(e.target.value)} className={inputClass}>{LEVELS.map((l) => <option key={l} value={l}>ML-KEM-{l}</option>)}</select></Field>
              <Field label="Mode"><select value={mode} onChange={(e) => setMode(e.target.value)} className={inputClass}>{MODES.map((m) => <option key={m} value={m} disabled={!modeAllowed(level, m)}>{MODE_LABELS[m].split(" (")[0]}</option>)}</select></Field>
            </div>
            <p className="mb-0 mt-2 text-xs text-slate-500">{MODE_LABELS[mode]}</p>
            <label className="mt-3 flex items-center gap-2 text-sm"><input type="checkbox" checked={gcm} onChange={(e) => setGcm(e.target.checked)} /> Use AES-GCM instead of AES-CBC + HMAC</label>
            <div className="mt-3">
              <Field label="Passphrase for the secret key file" hint="At least 8 characters. It protects the receiver's secret key file and is never stored. Without it the message cannot be read.">
                <span className="flex gap-2"><input type={showPass ? "text" : "password"} value={passphrase} onChange={(e) => setPassphrase(e.target.value)} autoComplete="new-password" className={inputClass} />
                  <button type="button" onClick={() => setShowPass(!showPass)} className="mt-1 rounded-xl border border-slate-300 px-3 text-xs font-bold">{showPass ? "Hide" : "Show"}</button></span>
              </Field>
            </div>
          </Card>
          <div className="flex flex-wrap items-center gap-3">
            <GradientButton onClick={run} disabled={busy || Boolean(problem)}>{busy ? "Hiding..." : "Hide the message"}</GradientButton>
            {problem && <span className="text-sm text-slate-500">{problem}</span>}
          </div>
          {error && <Notice tone="bad">{error}</Notice>}
        </div>

        <div className="space-y-5">
          {!result && !busy && <Card title="Result"><p className="m-0 text-sm text-slate-500">The stego file, the keys, the measured times and the sender's key steps appear here after you press <b>Hide the message</b>.</p></Card>}
          {result && <HideResult run={result} tab={tab} setTab={setTab} onDiscard={discard} />}
        </div>
      </div>
    </div>
  );
}

function HideResult({ run, tab, setTab, onDiscard }) {
  const t = run.trace;
  const stegoUrl = run.files.find((f) => f.name === "stego.wav").url;
  return (
    <>
      <Notice tone="ok">Message hidden. The stego file sounds the same; download it together with the key file. These files are kept for {run.expires_in_minutes} minutes.</Notice>
      <Notice tone={run.backend.is_liboqs ? "info" : "warn"}>{run.backend.banner}{run.backend.warning ? ` ${run.backend.warning}` : ""}</Notice>
      <div className="grid grid-cols-2 gap-3">
        <Stat label="Message" value={fmtBytes(run.cards.message_bytes)} icon="✉️" tone="indigo" />
        <Stat label="Header in audio" value={fmtBytes(run.cards.header_bytes)} note="found by the receiver" icon="🧩" tone="cyan" />
        <Stat label="ML-KEM ciphertext" value={`${run.cards.kem_ct_len} B`} icon="🔐" tone="pink" />
        <Stat label="Hide time" value={fmtMs(run.cards.hide_ms)} note={`${run.settings.cipher}, ML-KEM-${run.settings.level}`} icon="⏱️" tone="amber" />
      </div>
      <Audio label="Listen: the stego file" path={stegoUrl} />
      <Tabs tabs={[["files", "Files"], ["keys", "Sender keys"], ["time", "Time of each stage"], ["sign", "Signature"]]} value={tab} onChange={setTab} />
      {tab === "files" && (
        <Card title="Download" note="the receiver needs the stego file and the key file">
          <Table head={["File", "Size", ""]} rows={run.files.map((f) => [f.label, fmtBytes(f.bytes), <Download key={f.name} path={f.url} label="Download" filename={f.name} />])} />
          {run.files.some((f) => f.name === "qkd_sim.key") && <p className="mb-0 mt-2 text-xs text-slate-500">The simulated-QKD file is part of this mode: the receiver needs it too. In a real system that key would come over a quantum channel; here it is simulated.</p>}
          <div className="mt-4 flex flex-wrap gap-2">
            <Link to="/stego/decrypt" className="rounded-full bg-brand px-4 py-1.5 text-sm font-bold text-white">Decrypt and measure →</Link>
            <Link to="/stego/compare" className="rounded-full border border-slate-300 bg-white px-4 py-1.5 text-sm font-semibold hover:border-brand hover:text-brand">Compare 3 audios →</Link>
            <SoftButton onClick={onDiscard}>Delete these files from the server now</SoftButton>
          </div>
        </Card>
      )}
      {tab === "keys" && (
        <Card title="The sender's keys in this run" note="fingerprints only: the keys themselves are never shown">
          <ol className="m-0 space-y-3 pl-5 text-sm">
            <li><b>Receiver public key</b> ({t.ek_bytes} B) fingerprint <Mono>{t.ek_fp}</Mono>; starts <Mono>{shortHex(t.ek_preview, 24)}</Mono></li>
            <li><b>Encapsulation</b>: ML-KEM gives a ciphertext of {t.ct_len} B (fingerprint <Mono>{t.ct_fp}</Mono>) and a {t.ss_len}-byte shared secret (fingerprint <Mono>{t.ss_fp}</Mono>)</li>
            <li><b>Key derivation (HKDF)</b> splits the secret into the keys below{t.qkd_fp ? <>; the simulated-QKD key (fingerprint <Mono>{t.qkd_fp}</Mono>) is mixed in</> : null}</li>
            <li><b>Secret key file</b> ({t.dk_info.bytes} B, fingerprint <Mono>{t.dk_fp}</Mono>) is stored encrypted with your passphrase using scrypt (N={t.dk_info.scrypt_n}, r={t.dk_info.r}, p={t.dk_info.p}), salt <Mono>{shortHex(t.dk_info.salt, 16)}</Mono></li>
          </ol>
          <div className="mt-3"><KeyTable keys={t.keys} /></div>
          {run.qkd && <p className="mb-0 mt-3 text-sm text-slate-600">Simulated QKD (BB84): {run.qkd.sessions} session(s), estimated error rate {(run.qkd.qber_est * 100).toFixed(2)} %, {run.qkd.classical_bytes} bytes of classical messages. This is a software simulation, not quantum security.</p>}
        </Card>
      )}
      {tab === "time" && <Card title="Computational time of each hide stage" note="one run, this machine"><StageBars times={run.times_hide} title="Hide" /></Card>}
      {tab === "sign" && (
        <Card title="Sender signature (ML-DSA-65)">
          {run.signing.available ? (
            <div className="space-y-2 text-sm">
              <p className="m-0">The stego file was signed, so the receiver can check who sent it. Download the signature and the verification key and give them to the receiver.</p>
              <Table head={["Item", "Value"]} rows={[["Signing time", fmtMs(run.signing.sign_ms)], ["Signature", `${run.signing.signature_bytes} B`], ["Verification key", `${run.signing.vk_bytes} B`], ["Key fingerprint", <Mono key="f">{run.signing.fingerprint}</Mono>],
                ["Receiver key check", run.signing.ek_check && run.signing.ek_check.genuine ? "the receiver's public key is the genuine one" : "not confirmed"]]} />
            </div>
          ) : <Notice tone="info">Signing is not available on this machine: {run.signing.reason}. Without a signature, decrypting does not prove who sent the file.</Notice>}
        </Card>
      )}
    </>
  );
}
