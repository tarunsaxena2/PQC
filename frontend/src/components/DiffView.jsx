import { countChanges, splitDiff } from "../diff.js";

const ROW = {
  add: "bg-green-100 text-green-900",
  del: "bg-red-100 text-red-900",
  ctx: "text-slate-700",
  hunk: "bg-slate-100 text-slate-500",
};
const MARK = { add: "+", del: "-", ctx: " ", hunk: "" };

// A unified diff, one block per file, red for removed lines and green for added ones. The text is shown as text
// (React escapes it), never as HTML, because it comes from the uploaded code.
export default function DiffView({ diff }) {
  const files = splitDiff(diff);
  if (!files.length) return <p className="text-sm text-slate-500">No code change to show.</p>;
  return (
    <div className="space-y-3">
      {files.map((file, index) => {
        const { added, removed } = countChanges(file);
        return (
          <div key={`${file.path}-${index}`} className="overflow-hidden rounded border border-slate-200">
            <div className="flex items-center justify-between bg-slate-50 px-3 py-1.5 text-xs">
              <span className="font-mono">
                {file.path}
                {file.isNew && <span className="ml-2 rounded bg-blue-100 px-1.5 py-0.5 text-blue-800">new file</span>}
              </span>
              <span>
                <span className="text-green-700">+{added}</span> <span className="text-red-700">-{removed}</span>
              </span>
            </div>
            <div className="max-h-96 overflow-auto bg-white font-mono text-xs" role="table" aria-label={`Changes in ${file.path}`}>
              {file.lines.map((line, i) => (
                <div key={i} className={`flex whitespace-pre ${ROW[line.kind]}`} role="row">
                  <span className="w-10 shrink-0 select-none px-1 text-right text-slate-400">{line.oldNo ?? ""}</span>
                  <span className="w-10 shrink-0 select-none px-1 text-right text-slate-400">{line.newNo ?? ""}</span>
                  <span className="w-4 shrink-0 select-none text-center">{MARK[line.kind]}</span>
                  <span>{line.kind === "hunk" ? line.text : line.text || " "}</span>
                </div>
              ))}
            </div>
          </div>
        );
      })}
    </div>
  );
}
