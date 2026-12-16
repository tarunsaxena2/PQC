"""
finding_context.py - the code snippet and the source-to-sink chain shown on the Finding detail page (Week 2, Day 4).

No web framework in here, so it is easy to test.

  read_context(root, rel_path, line)      the lines around a finding, read from the uploaded code (never executed)
  build_chain(finding, same_file)         where a key is made ("source") and where it is used ("sink")

The chain is a same-file heuristic, not data-flow analysis: a finding whose purpose is keygen or key-material is
a source; encrypt, decrypt, sign, verify, key-agreement and hash findings are sinks. A sink is paired with the nearest
source ABOVE it in the same file; a source is paired with the sinks BELOW it. Variables are not tracked, so the page
labels it "same file, by position". Static analysis cannot be sound, and this view says so instead of hiding it.
"""
import os

RADIUS = 5                       # lines shown above and below the flagged line
MAX_LINE_CHARS = 300
MAX_FILE_BYTES = 1_000_000
MAX_SINKS = 4                    # sinks listed after a source

SOURCE_PURPOSES = ("keygen", "key-material")
SINK_PURPOSES = ("encrypt", "decrypt", "sign", "verify", "key-agreement", "hash")

_SOURCE_NOTE = "Key or key material is created or loaded here."
_SINK_NOTE = {
    "encrypt": "The key is used to encrypt here.", "decrypt": "The key is used to decrypt here.",
    "sign": "The key is used to sign here.", "verify": "The key is used to verify a signature here.",
    "key-agreement": "The key is used for key agreement here.", "hash": "The hash is computed here.",
}


def read_context(root, rel_path, line, radius=RADIUS):
    """{"start_line", "lines", "highlight_line"} or None when the file cannot be read safely.

    The path must stay inside `root` (no ../ and no absolute paths), the file must be a regular file under 1 MB,
    and `line` must exist in it. A problem returns None: the detail page then simply shows no snippet."""
    if not rel_path or not isinstance(line, int) or line < 1:
        return None
    root = os.path.abspath(root)
    path = os.path.abspath(os.path.join(root, *str(rel_path).replace("\\", "/").split("/")))
    try:
        if os.path.commonpath([root, path]) != root or os.path.islink(path) or not os.path.isfile(path):
            return None
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return None
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        lines = [ln.rstrip("\r") for ln in text.split("\n")]
        if text.endswith("\n"):
            lines.pop()                                  # the empty piece after the last newline is not a line
    except (OSError, ValueError):
        return None
    if line > len(lines):
        return None
    start, end = max(1, line - radius), min(len(lines), line + radius)
    return {"start_line": start, "highlight_line": line,
            "lines": [ln[:MAX_LINE_CHARS] for ln in lines[start - 1:end]]}


def _step(kind, item, note):
    return {"kind": kind, "file": item["file"], "line": item["line"], "note": note}


def build_chain(finding, same_file):
    """finding and same_file entries are dicts with file, line, usage_purpose (same_file includes the finding).
    Returns a list of {"kind": "source" | "sink", "file", "line", "note"} in the order they appear in the file."""
    purpose = finding.get("usage_purpose") or "unknown"
    others = sorted((f for f in same_file if f["line"] != finding["line"]), key=lambda f: f["line"])
    if purpose in SOURCE_PURPOSES:
        sinks = [f for f in others if f["line"] > finding["line"] and f.get("usage_purpose") in SINK_PURPOSES]
        chain = [_step("source", finding, _SOURCE_NOTE)]
        chain += [_step("sink", f, _SINK_NOTE[f["usage_purpose"]]) for f in sinks[:MAX_SINKS]]
        return chain
    if purpose in SINK_PURPOSES:
        sources = [f for f in others if f["line"] < finding["line"] and f.get("usage_purpose") in SOURCE_PURPOSES]
        chain = [_step("source", sources[-1], _SOURCE_NOTE)] if sources else []
        chain.append(_step("sink", finding, _SINK_NOTE[purpose]))
        return chain
    return [_step("sink", finding, "This line matches a rule, but its use (encrypt, sign, ...) is not clear from the code.")]
