"""
js_check.py - run Node.js to check and execute JavaScript patches (Solo plan, Day 21).

    node_available()                 Node.js is on PATH
    can_run_helpers()                Node is new enough to require() the ES-module-only @noble/post-quantum
                                     (20.19+, 22.12+, 23+) AND the package can be found
    syntax_check(files, timeout)     `node --check` on every .js/.cjs/.mjs file -> (ok, output)
    run(files, entry, timeout)       write the files to a temp folder, run `node entry` -> (ok, output)

@noble/post-quantum is looked for in $PQC_NODE_MODULES, then <repo>/node_modules (npm install).
Uploaded code is never executed here: only the templates' own helper files and the benchmark
snippets (written by this project) are run.
"""
import os
import re
import shutil
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOBLE = os.path.join("@noble", "post-quantum")
_ESM = re.compile(r"^\s*(?:import\s+[\w{*\"']|export\s+(?:default|const|function|class|async|\{))", re.M)


def node_available():
    return shutil.which("node") is not None


def node_version():
    """(major, minor) of the installed Node.js, or None."""
    if not node_available():
        return None
    try:
        out = subprocess.run(["node", "--version"], capture_output=True, text=True, timeout=15).stdout
        m = re.match(r"v(\d+)\.(\d+)", out.strip())
        return (int(m.group(1)), int(m.group(2))) if m else None
    except (OSError, subprocess.SubprocessError):
        return None


def can_require_esm(version=None):
    """require() of an ES module works without a flag from Node 20.19 / 22.12 / 23."""
    v = version or node_version()
    if not v:
        return False
    major, minor = v
    return major >= 23 or (major == 22 and minor >= 12) or (major == 20 and minor >= 19)


def noble_dir():
    """Folder that holds node_modules/@noble/post-quantum, or None."""
    for folder in (os.environ.get("PQC_NODE_MODULES"), os.path.join(ROOT, "node_modules")):
        if folder and os.path.isdir(os.path.join(folder, NOBLE)):
            return folder
    return None


def can_run_helpers():
    return node_available() and can_require_esm() and noble_dir() is not None


def _write(folder, files):
    for rel, text in files.items():
        path = os.path.join(folder, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)


def syntax_check(files, timeout=60):
    """`node --check` on every JavaScript file. A .js file with import/export syntax is checked as .mjs."""
    if not node_available():
        return None, "Node.js not found (install Node 20.19+ or 22.12+)"
    with tempfile.TemporaryDirectory(prefix="pqc_js_") as folder:
        names = {}
        for rel, text in files.items():
            ext = os.path.splitext(rel)[1].lower()
            if ext not in (".js", ".cjs", ".mjs", ".jsx"):
                continue
            check = rel[:-len(ext)] + ".mjs" if ext in (".js", ".jsx") and _ESM.search(text) else rel
            names[rel] = check
        _write(folder, {names[rel]: files[rel] for rel in names})
        for rel, check in names.items():
            try:
                run = subprocess.run(["node", "--check", os.path.join(folder, check)], capture_output=True,
                                     text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return False, "timeout after %s s" % timeout
            if run.returncode != 0:
                return False, ("%s: %s" % (rel, (run.stderr or run.stdout).strip()))[-800:]
    return True, ""


def run(files, entry, timeout=60):
    """Write `files` {relative path: text} to a temp folder and run `node entry` there."""
    if not node_available():
        return False, "Node.js not found"
    with tempfile.TemporaryDirectory(prefix="pqc_js_") as folder:
        _write(folder, files)
        env = dict(os.environ)
        nd = noble_dir()
        if nd:
            env["NODE_PATH"] = nd
        try:
            proc = subprocess.run(["node", "--no-warnings", entry], cwd=folder, capture_output=True, text=True,
                                  timeout=timeout, env=env)
        except subprocess.TimeoutExpired:
            return False, "timeout after %s s" % timeout
        return proc.returncode == 0, (proc.stdout + proc.stderr).strip()[-800:]
