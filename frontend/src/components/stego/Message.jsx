import { useEffect, useState } from "react";

import { useAuth } from "../../auth.jsx";
import { fmtBytes, messageTitle } from "../../stego.js";
import { Card, Download, Notice, SoftButton } from "./ui.jsx";

function BlobImage({ path }) {
  const { api } = useAuth();
  const [src, setSrc] = useState(null);
  useEffect(() => {
    let url = null;
    let alive = true;
    api.fetchBlob(path).then(({ blob }) => { if (alive) { url = URL.createObjectURL(blob); setSrc(url); } }).catch(() => {});
    return () => { alive = false; if (url) URL.revokeObjectURL(url); };
  }, [api, path]);
  return src ? <img src={src} alt="The hidden image, recovered" className="max-h-80 rounded-xl border border-slate-200" /> : <p className="text-sm text-slate-400">Loading image...</p>;
}

// What came out of the audio: text, an image, or a file to download.
export default function MessagePanel({ message, differs }) {
  const [copied, setCopied] = useState(false);
  return (
    <Card title={messageTitle(message)} note={fmtBytes(message.bytes)}>
      {differs === true && <div className="mb-3"><Notice tone="bad">The decrypted content is NOT the same as what was hidden. Do not trust it.</Notice></div>}
      {differs === false && <div className="mb-3"><Notice tone="ok">The decrypted content is exactly what was hidden (compared byte for byte).</Notice></div>}
      {message.kind === "text" && (
        <>
          <textarea readOnly value={message.text} rows={Math.min(10, Math.max(3, message.text.split("\n").length))} aria-label="Decrypted message" className="w-full rounded-xl border border-slate-200 bg-slate-50 p-3 font-mono text-sm" />
          {message.truncated && <p className="text-xs text-amber-700">Only the first part is shown; download the whole file.</p>}
          <div className="mt-2 flex gap-2">
            <SoftButton onClick={() => { navigator.clipboard && navigator.clipboard.writeText(message.text); setCopied(true); setTimeout(() => setCopied(false), 1500); }}>{copied ? "Copied" : "Copy"}</SoftButton>
            {message.download_url && <Download path={message.download_url} label="Download as file" filename={message.file_name || "message.txt"} />}
          </div>
        </>
      )}
      {message.kind === "image" && <><BlobImage path={message.download_url} /><div className="mt-2"><Download path={message.download_url} label="Download image" filename={message.file_name || "hidden-image"} /></div></>}
      {message.kind === "binary" && (
        <div className="flex flex-wrap items-center gap-3 text-sm">
          <span>A file of {fmtBytes(message.bytes)}{message.file_name ? ` (${message.file_name})` : ""}.</span>
          <Download path={message.download_url} label="Download the file" filename={message.file_name || "decrypted.bin"} />
        </div>
      )}
    </Card>
  );
}
