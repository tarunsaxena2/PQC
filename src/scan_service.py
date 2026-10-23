"""
scan_service.py - the logic behind the Scan page (Solo plan, Day 5).

No Streamlit in here, so it can be tested without a browser and reused by the
later pages. Functions:

    scan_folder(path)          scan a local folder or file
    scan_zip(data)             safely extract an uploaded zip, then scan it
    download_github(url)       download a public GitHub repo as a zip (stdlib)                  (Day 22)
    scan_github(url)           download_github, then scan_zip                                   (Day 22)
    scan_snippet(text, lang)   scan one pasted snippet                                           (Day 22)
    build_patches(res, root)   one PQC patch per finding, made while the code is still on disk   (Day 25)
    findings_rows(findings)    findings as flat rows for a table
    summarize(result)          counts shown above the table
"""
import math
import os
import tempfile
import time
from collections import Counter

try:
    from scanner import scan, ScanResult
    from ingest import safe_extract_zip, IngestError, Limits, fetch_github_zip, write_snippet
except ImportError:
    from src.scanner import scan, ScanResult
    from src.ingest import safe_extract_zip, IngestError, Limits, fetch_github_zip, write_snippet

PATCH_BUDGET_SECONDS = 20
PATCH_BATCH = 50
MAX_SOURCES_BYTES = 10 * 1024 * 1024


def build_patches(res, root, budget=None):
    """Attach res.patches (one Patch per finding) and res.sources (the original text of every file a patch
    changes, so merged diffs can be made after the upload is deleted).

    Patches are computed on text only; nothing is written or executed. They are made in batches of 50 and
    stop after `budget` seconds (default 20): the findings left get an "unsupported" patch that says so.
    The patched file text (new_source) is dropped to keep the session small; patch_export.restore() rebuilds
    it from res.sources when a patch is verified. A failure here never fails the scan.
    """
    try:
        try:
            import patcher
        except ImportError:                           # imported as src.scan_service (tests, other tools)
            from src import patcher
        budget = PATCH_BUDGET_SECONDS if budget is None else budget
        root = os.path.abspath(root if os.path.isdir(root) else (os.path.dirname(root) or "."))
        started, patches, findings = time.monotonic(), [], res.findings
        for i in range(0, len(findings), PATCH_BATCH):
            if time.monotonic() - started > budget:
                for f in findings[i:]:
                    p = patcher.generate_patch(dict(f), None)
                    p.finding_id = patcher.finding_id(f)
                    p.notes = ["Patch generation stopped: the time limit for one scan was reached."]
                    patches.append(p)
                break
            patches += patcher.generate_patches(findings[i:i + PATCH_BATCH], root)
        sources, total = {}, 0
        wanted = {p.file for p in patches if p.status == "generated"}
        wanted |= {rel for p in patches if p.status == "generated" for rel in p.modified_files}
        for rel in sorted(wanted):
            try:
                path = os.path.abspath(os.path.join(root, *rel.split("/")))
                if os.path.commonpath([root, path]) != root or os.path.getsize(path) > MAX_CONTEXT_FILE:
                    continue
                text = patcher.read_text(path)
            except (OSError, ValueError):
                continue
            if total + len(text) > MAX_SOURCES_BYTES:
                break
            sources[rel], total = text, total + len(text)
        for p in patches:
            p.new_source = ""
        res.patches, res.sources = patches, sources
    except Exception as exc:                          # patches are an extra: never fail the scan
        res.errors.append("patch generation failed: %s" % exc)
    return res


CONTEXT_RADIUS = 5
MAX_CONTEXT_FINDINGS = 5000
MAX_CONTEXT_LINE = 300
MAX_CONTEXT_FILE = 1024 * 1024


def attach_context(findings, root, radius=CONTEXT_RADIUS):
    """Add finding["context"] = {"start", "line", "lines"}: the lines around each finding, read while the
    scanned code is still on disk (uploads are deleted right after the scan). Lines are cut at 300 characters.
    Files outside root, unreadable or over 1 MB, and findings past the first 5,000, get no context."""
    root = os.path.abspath(root if os.path.isdir(root) else (os.path.dirname(root) or "."))
    cache = {}
    for n, f in enumerate(findings):
        if n >= MAX_CONTEXT_FINDINGS:
            break
        rel, line = f.get("file"), f.get("line")
        if not rel or not isinstance(line, int) or line < 1:
            continue
        path = os.path.abspath(os.path.join(root, *str(rel).replace("\\", "/").split("/")))
        try:
            if os.path.commonpath([root, path]) != root:
                continue
        except ValueError:
            continue
        if path not in cache:
            try:
                if os.path.getsize(path) > MAX_CONTEXT_FILE:
                    raise OSError("too large")
                with open(path, encoding="utf-8", errors="replace") as fh:
                    cache[path] = [ln.rstrip("\r") for ln in fh.read().split("\n")]
            except OSError:
                cache[path] = None
        lines = cache[path]
        if not lines or line > len(lines):
            continue
        start, end = max(1, line - radius), min(len(lines), line + radius)
        f["context"] = {"start": start, "line": line, "lines": [ln[:MAX_CONTEXT_LINE] for ln in lines[start - 1:end]]}
    return findings


TABLE_COLUMNS = ("file", "line", "language", "primitive", "key_size",
                 "key_size_source", "confidence", "pattern_id", "snippet")


def scan_folder(path):
    """Scan a local folder/file. Never raises: problems go into result.errors."""
    path = os.path.expanduser(str(path).strip().strip('"'))
    if not path or not os.path.exists(path):
        res = ScanResult(findings=[])
        res.errors.append("Path not found: " + (path or "(empty)"))
        return res
    res = scan(path)
    attach_context(res.findings, path)
    build_patches(res, path)
    return res


def scan_zip(data, limits=None, symlinks="reject", progress=None):
    """Extract an uploaded zip into a temp folder, scan it, delete the folder.

    Raises IngestError when the archive is rejected (zip-slip, bomb, ...).
    progress(fraction, text), when given, is called at the extract / scan / done steps.
    """
    say = progress or (lambda fraction, text: None)
    with tempfile.TemporaryDirectory(prefix="pqc_scan_") as tmp:
        say(0.55, "Checking and extracting the archive...")
        count = safe_extract_zip(data, tmp, limits or Limits(), symlinks=symlinks)
        say(0.75, "Scanning %d files..." % count)
        res = scan(tmp)
        attach_context(res.findings, tmp)
        build_patches(res, tmp)
    say(1.0, "Done: %d findings" % len(res.findings))
    return res


def download_github(url, limits=None, opener=None, progress=None):
    """Download a public GitHub repository. Returns (zip bytes, label like 'owner/repo@branch').

    progress(fraction 0..0.5, text): the size is unknown while it streams, so the bar fills along a curve
    (about 40% after 3 MB) and the text shows the real number of megabytes.
    """
    def on_chunk(done, _cap):
        if progress:
            progress(0.5 * (1 - math.exp(-done / (3 * 2 ** 20))), "Downloading... %.1f MB" % (done / 2 ** 20))
    return fetch_github_zip(url, limits, opener, progress=on_chunk)


def scan_github(url, limits=None, opener=None, progress=None):
    """Download a public GitHub repository and scan it. Returns (ScanResult, label like 'owner/repo@branch').

    Raises IngestError for a bad URL, a missing/private repo, a network problem, an oversized download or
    an unsafe archive. The downloaded code is only read, never executed.
    """
    data, label = download_github(url, limits, opener, progress)
    return scan_zip(data, limits, symlinks="skip", progress=progress), label


def scan_snippet(text, language="Auto-detect"):
    """Scan one pasted snippet. language: Python / Java / JavaScript / TypeScript, anything else = guess."""
    with tempfile.TemporaryDirectory(prefix="pqc_snippet_") as tmp:
        write_snippet(text, language, tmp)
        res = scan(tmp)
        attach_context(res.findings, tmp)
        build_patches(res, tmp)
    return res


def findings_rows(findings):
    """One flat dict per finding, columns in TABLE_COLUMNS order."""
    rows = []
    for f in findings:
        row = {c: f.get(c) for c in TABLE_COLUMNS}
        row["snippet"] = (row["snippet"] or "")[:120]
        rows.append(row)
    return rows


def summarize(result):
    """Numbers for the summary strip above the findings table."""
    f = result.findings
    return {
        "findings": len(f),
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "seconds": result.seconds,
        "by_primitive": dict(Counter(x["primitive"] for x in f)),
        "by_language": dict(Counter(x["language"] for x in f)),
        "unknown_size": sum(1 for x in f if x.get("key_size") is None),
        "errors": list(result.errors),
        "timed_out": bool(getattr(result, "timed_out", False)),
    }
