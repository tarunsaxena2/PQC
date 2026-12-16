"""
evaluate.py - corpus evaluation and independent precision / recall (Solo plan, Day 29-30).

The proposal claims "20+ repos, 3 languages, >90% precision". This script produces the numbers behind that claim
and is built so the numbers cannot be flattered: the repos are pinned to commit SHAs, the precision sample and the
recall annotation are done by people who did not write the patterns, and every result is printed as it is.

Steps (run them in this order; every one is repeatable):

    python evaluate.py check                 # is data/corpus.json a valid corpus? (counts, SHAs, LOC rules)
    python evaluate.py pin                   # fill in missing commit SHAs from GitHub          (needs git + internet)
    python evaluate.py fetch                 # shallow-clone every repo at its SHA into data/corpus/   (git + internet)
    python evaluate.py classify              # set size_class (small/medium/large) in corpus.json from the measured LOC
    python evaluate.py run                   # scan every repo -> docs/evaluation.md + outputs/evaluation.json
    python evaluate.py web                   # scan the repos marked "web_flow" through the website's GitHub flow
    python evaluate.py sample                # labelling sheets for the other team members -> data/labels/
    python evaluate.py score                 # (Day 30) precision and recall from the filled-in sheets

Repos are only read as text. Nothing from a corpus repo is ever executed.
"""
import argparse
import csv
import json
import math
import os
import random
import re
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "src"))

from src.scanner import ScanOptions, SKIP_DIRS, _looks_minified, scan  # noqa: E402

CORPUS_PATH = os.path.join(ROOT, "data", "corpus.json")
REPOS_DIR = os.path.join(ROOT, "data", "corpus")        # git-ignored: the cloned repos
EVAL_DIR = os.path.join(ROOT, "outputs", "eval")        # one findings file per repo (git-ignored)
LABELS_DIR = os.path.join(ROOT, "data", "labels")       # sheets that people fill in (committed)
EVAL_MD = os.path.join(ROOT, "docs", "evaluation.md")
EVAL_JSON = os.path.join(ROOT, "outputs", "evaluation.json")
METRICS_MD = os.path.join(ROOT, "docs", "metrics.md")

# The three languages the proposal promises. Findings in other languages (.c, .go ...) are not evaluated.
EXTENSIONS = {
    "python": {".py"},
    "java": {".java"},
    "javascript": {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"},
}
LANGUAGES = tuple(EXTENSIONS)
GROUP_OF = {"python": "python", "java": "java", "javascript": "javascript", "typescript": "javascript"}
SHORT = {"python": "py", "java": "java", "javascript": "js"}

MIN_REPOS = 20
MIN_PER_LANGUAGE = {"python": 8, "java": 6, "javascript": 6}
MAX_SMALL_LOC = 10_000          # "<10k LOC" repos
MAX_ANNOTATE_LOC = 60_000       # hand annotation uses the keyword hints file, so 40k LOC is still a 1-2 hour job
BIG_LOC = 500_000               # at least one repo above this
MIN_WEB_FLOW = 3
SAMPLE_PER_LANGUAGE = 30
RECALL_REPOS_PER_LANGUAGE = 2
RECALL_LINE_TOLERANCE = 2
SAMPLE_SEED = 2026
TARGET = 0.90
CONTEXT_LINES = 3
MAX_HINTS = 400
HINT_WORDS = ("rsa", "ecdsa", "ecdh", "x25519", "ed25519", "diffie", "dsa", "aes", "des", "rc4", "blowfish", "sha1",
              "sha-1", "sha256", "sha-256", "sha512", "md5", "hmac", "cipher", "keypair", "keygen", "generatekey",
              "createhash", "createcipher", "createsign", "signature", "messagedigest", "secretkey", "pbkdf",
              "bcrypt", "jwt", "x509", "ssl", "tls", "crypto")


# ---------------------------------------------------------------- corpus file

def load_corpus(path=CORPUS_PATH):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def save_corpus(corpus, path=CORPUS_PATH):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(corpus, f, indent=2, ensure_ascii=False)
        f.write("\n")


def repo_dir(entry, repos_dir=REPOS_DIR):
    return os.path.join(repos_dir, entry["name"])


def check_corpus(corpus, measured=None):
    """Return a list of problems (empty list = the corpus meets the plan's rules).

    measured: {repo name: LOC} when the repos have been fetched; the LOC rules are only checked for those.
    """
    problems = []
    repos = corpus.get("repos", [])
    names = [r.get("name") for r in repos]
    if len(set(names)) != len(names):
        problems.append("repo names must be unique")
    if len(repos) < MIN_REPOS:
        problems.append("%d repos, need at least %d" % (len(repos), MIN_REPOS))
    for lang, need in MIN_PER_LANGUAGE.items():
        have = sum(1 for r in repos if r.get("language") == lang)
        if have < need:
            problems.append("%s: %d repos, need at least %d" % (lang, have, need))
    for r in repos:
        if r.get("language") not in LANGUAGES:
            problems.append("%s: language must be one of %s" % (r.get("name"), ", ".join(LANGUAGES)))
        if not str(r.get("url", "")).startswith("https://github.com/"):
            problems.append("%s: url must be a https://github.com/... address" % r.get("name"))
    missing = [r["name"] for r in repos if not r.get("sha")]
    if missing:
        problems.append("no commit SHA yet for %d repo(s): run `python evaluate.py pin` (%s)" % (
            len(missing), ", ".join(missing[:5]) + (" ..." if len(missing) > 5 else "")))
    if sum(1 for r in repos if r.get("web_flow")) < MIN_WEB_FLOW:
        problems.append("fewer than %d repos are marked web_flow" % MIN_WEB_FLOW)
    for lang in LANGUAGES:
        if sum(1 for r in repos if r.get("language") == lang and r.get("recall_annotate")) != RECALL_REPOS_PER_LANGUAGE:
            problems.append("%s: exactly %d repos must be marked recall_annotate" % (lang, RECALL_REPOS_PER_LANGUAGE))
    if measured:
        if not any(v > BIG_LOC for v in measured.values()):
            problems.append("no fetched repo has more than %d LOC" % BIG_LOC)
        for r in repos:
            loc = measured.get(r["name"])
            if loc is not None and r.get("size_class") == "small" and loc >= MAX_SMALL_LOC:
                problems.append("%s: marked small but has %d LOC (limit %d)" % (r["name"], loc, MAX_SMALL_LOC))
            if loc is not None and r.get("web_flow") and loc > 400_000:
                problems.append("%s: too big for the website's 50 MB / 20k file limits (web_flow)" % r["name"])
            if loc is not None and r.get("recall_annotate") and loc > MAX_ANNOTATE_LOC:
                problems.append("%s: %d LOC is too much to annotate by hand (recall_annotate)" % (r["name"], loc))
    return problems


# ---------------------------------------------------------------- pin / fetch (git + internet)

def _git(*args, cwd=None, timeout=300, retries=1):
    """Run git. Network commands pass retries=3: a dropped TLS connection or a timeout is tried again (waiting
    2, 4 seconds). "repository not found" is final and is not retried. A timeout returns code 124, it never raises."""
    res = None
    for attempt in range(1, max(1, retries) + 1):
        try:
            res = subprocess.run(["git"] + list(args), cwd=cwd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            res = subprocess.CompletedProcess(["git"] + list(args), 124, "", "timed out after %d seconds" % timeout)
        if res.returncode == 0 or "not found" in (res.stderr or "").lower() or attempt == retries:
            break
        time.sleep(2 * attempt)
    return res


def pin(corpus):
    """Fill every missing "sha" with the current head commit of the repository. Returns how many were pinned."""
    pinned = 0
    for r in corpus["repos"]:
        if r.get("sha"):
            continue
        out = _git("ls-remote", r["url"], r.get("ref") or "HEAD", timeout=60, retries=3)
        line = out.stdout.split("\n", 1)[0].strip()
        if out.returncode != 0 or not line:
            print("  could not pin %-24s %s" % (r["name"], (out.stderr.strip().splitlines() or ["no answer"])[-1]))
            continue
        r["sha"] = line.split()[0]
        pinned += 1
        print("  pinned %-24s %s" % (r["name"], r["sha"]))
    return pinned


def fetch(corpus, repos_dir=REPOS_DIR):
    """Shallow-clone every repo at its pinned SHA. A repo that is already at its SHA is left alone."""
    os.makedirs(repos_dir, exist_ok=True)
    failed = []
    for r in corpus["repos"]:
        if not r.get("sha"):
            print("  skip %-24s (no SHA, run pin first)" % r["name"])
            failed.append(r["name"])
            continue
        d = repo_dir(r, repos_dir)
        if os.path.isdir(os.path.join(d, ".git")) and _git("rev-parse", "HEAD", cwd=d).stdout.strip() == r["sha"]:
            print("  ok   %-24s already at %s" % (r["name"], r["sha"][:10]))
            continue
        os.makedirs(d, exist_ok=True)
        steps = [("init", "-q"), ("remote", "add", "origin", r["url"]), ("fetch", "-q", "--depth", "1", "origin", r["sha"]),
                 ("checkout", "-q", "FETCH_HEAD")]
        for step in steps:
            res = _git(*step, cwd=d, timeout=900, retries=3 if step[0] == "fetch" else 1)
            if res.returncode != 0 and step[0] != "remote":
                print("  FAIL %-24s git %s: %s" % (r["name"], step[0], res.stderr.strip()[-200:]))
                failed.append(r["name"])
                break
        else:
            print("  ok   %-24s %s" % (r["name"], r["sha"][:10]))
    return failed


def size_class_of(loc):
    return "small" if loc < MAX_SMALL_LOC else ("large" if loc >= BIG_LOC else "medium")


def classify(corpus, measured):
    """Set size_class from measured LOC. Returns [(name, old, new)] for the repos that changed."""
    changed = []
    for r in corpus["repos"]:
        loc = measured.get(r["name"])
        if loc is None:
            continue
        new = size_class_of(loc)
        if r.get("size_class") != new:
            changed.append((r["name"], r.get("size_class"), new))
            r["size_class"] = new
    return changed


# ---------------------------------------------------------------- measuring

def count_loc(directory, language):
    """Non-blank lines in the repo's source files of one language (node_modules, .git, minified files ignored)."""
    exts = EXTENSIONS[language]
    total = 0
    for dirpath, dirnames, filenames in os.walk(directory):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if os.path.splitext(name)[1].lower() not in exts:
                continue
            path = os.path.join(dirpath, name)
            try:
                if os.path.getsize(path) > 5_000_000 or _looks_minified(path):
                    continue
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    total += sum(1 for line in f if line.strip())
            except OSError:
                continue
    return total


def _supported(findings):
    keep, other = [], 0
    for f in findings:
        if GROUP_OF.get(f.get("language")):
            keep.append(f)
        else:
            other += 1
    return keep, other


def evaluate_repo(entry, directory, time_limit=600):
    """Scan one repo and return (row for the table, supported-language findings)."""
    loc = count_loc(directory, entry["language"])
    res = scan(directory, ScanOptions(time_limit_seconds=time_limit))
    findings, other = _supported(res.findings)
    by_primitive = {}
    for f in findings:
        by_primitive[f["primitive"]] = by_primitive.get(f["primitive"], 0) + 1
    row = {
        "repo": entry["name"], "language": entry["language"], "sha": entry.get("sha"), "loc": loc,
        "files_scanned": res.files_scanned, "files_skipped": res.files_skipped, "scan_seconds": res.seconds,
        "findings": len(findings), "by_primitive": dict(sorted(by_primitive.items())),
        "unsupported_language_findings": other, "timed_out": res.timed_out, "errors": list(res.errors)[:5],
    }
    return row, findings


def render_table(rows, missing=()):
    lines = ["# Evaluation corpus results", "",
             "Generated by `python evaluate.py run`. Repos are pinned to the commit SHA in `data/corpus.json`; "
             "LOC = non-blank lines in that repo's own language; scan time excludes download.", "",
             "| Repo | Language | LOC | Files scanned | Scan time (s) | Findings | By primitive |",
             "|---|---|---:|---:|---:|---:|---|"]
    for r in rows:
        prim = ", ".join("%s %d" % kv for kv in r["by_primitive"].items()) or "-"
        flag = " (stopped at time limit)" if r["timed_out"] else ""
        lines.append("| %s | %s | %s | %d | %.2f%s | %d | %s |" % (
            r["repo"], r["language"], format(r["loc"], ","), r["files_scanned"], r["scan_seconds"], flag,
            r["findings"], prim))
    if rows:
        lines.append("| **Total (%d repos)** | | **%s** | %d | %.2f | **%d** | |" % (
            len(rows), format(sum(r["loc"] for r in rows), ","), sum(r["files_scanned"] for r in rows),
            sum(r["scan_seconds"] for r in rows), sum(r["findings"] for r in rows)))
        lines += ["", "| Language | Repos | LOC | Findings |", "|---|---:|---:|---:|"]
        for lang in LANGUAGES:
            sub = [r for r in rows if r["language"] == lang]
            lines.append("| %s | %d | %s | %d |" % (lang, len(sub), format(sum(r["loc"] for r in sub), ","),
                                                    sum(r["findings"] for r in sub)))
    if missing:
        lines += ["", "Not evaluated (not fetched): " + ", ".join(missing)]
    lines += ["", "These numbers describe what the scanner reports. They say nothing about whether the reports are "
              "correct: that is measured separately by `python evaluate.py score` from sheets labelled by people.", ""]
    return "\n".join(lines)


def cmd_run(corpus, repos_dir=REPOS_DIR, eval_dir=EVAL_DIR, time_limit=600, md=EVAL_MD, js=EVAL_JSON):
    rows, missing = [], []
    os.makedirs(eval_dir, exist_ok=True)
    for entry in corpus["repos"]:
        d = repo_dir(entry, repos_dir)
        if not os.path.isdir(d):
            missing.append(entry["name"])
            continue
        row, findings = evaluate_repo(entry, d, time_limit)
        rows.append(row)
        with open(os.path.join(eval_dir, entry["name"] + ".json"), "w", encoding="utf-8") as f:
            json.dump({"repo": entry["name"], "language": entry["language"], "sha": entry.get("sha"),
                       "findings": findings}, f, indent=1)
        print("  %-24s %-10s %8s LOC  %6.2fs  %4d findings" % (
            row["repo"], row["language"], format(row["loc"], ","), row["scan_seconds"], row["findings"]))
    measured = {r["repo"]: r["loc"] for r in rows}
    os.makedirs(os.path.dirname(md), exist_ok=True)
    os.makedirs(os.path.dirname(js), exist_ok=True)
    with open(md, "w", encoding="utf-8", newline="\n") as f:
        f.write(render_table(rows, missing))
    with open(js, "w", encoding="utf-8") as f:
        json.dump({"rows": rows, "not_fetched": missing, "corpus_problems": check_corpus(corpus, measured)}, f, indent=2)
    return rows, missing


def cmd_web(corpus, eval_dir=EVAL_DIR, out=None, scan_github=None):
    """Scan the web_flow repos through the website's code path (GitHub URL -> download -> safe extract -> scan)
    and compare with the local scan. A difference is reported, not hidden."""
    if scan_github is None:
        from src.scan_service import scan_github as scan_github
    out = out or os.path.join(ROOT, "outputs", "evaluation_web.json")
    results = []
    for entry in corpus["repos"]:
        if not entry.get("web_flow"):
            continue
        url = "%s/tree/%s" % (entry["url"].rstrip("/"), entry["sha"]) if entry.get("sha") else entry["url"]
        item = {"repo": entry["name"], "url": url}
        started = time.time()
        try:
            res, label = scan_github(url)
            findings, _ = _supported(res.findings)
            item.update(status="ok", label=label, findings=len(findings), seconds=round(time.time() - started, 2))
            local = os.path.join(eval_dir, entry["name"] + ".json")
            if os.path.exists(local):
                with open(local, encoding="utf-8") as f:
                    item["local_findings"] = len(json.load(f)["findings"])
                item["same_as_local"] = item["local_findings"] == item["findings"]
        except Exception as exc:                      # IngestError, network problems ...: the table says so
            item.update(status="error", error="%s: %s" % (type(exc).__name__, str(exc)[:200]))
        results.append(item)
        print("  %-24s %s %s%s" % (entry["name"], item["status"], item.get("findings", item.get("error", "")),
                                "  (local scan: %s)" % item["local_findings"] if "local_findings" in item else ""))
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    return results


# ---------------------------------------------------------------- labelling sheets

PRECISION_FIELDS = ["id", "repo", "file", "line", "language", "primitive", "pattern_id", "snippet", "context",
                    "is_real_crypto", "purpose_correct", "labeler", "notes"]
RECALL_FIELDS = ["file", "line", "primitive", "purpose", "labeler", "notes"]


def _context(directory, rel, line):
    try:
        with open(os.path.join(directory, *rel.split("/")), "r", encoding="utf-8", errors="ignore") as f:
            lines = f.read().splitlines()
    except OSError:
        return ""
    lo, hi = max(1, line - CONTEXT_LINES), min(len(lines), line + CONTEXT_LINES)
    return "\n".join("%s%d: %s" % (">" if n == line else " ", n, lines[n - 1][:160]) for n in range(lo, hi + 1))


# Test code, benchmarks, examples and fixtures are not what a migration team has to fix first, and a crypto call in a test
# is nearly always "real", which would inflate precision. They are still scanned and counted in docs/evaluation.md;
# they are only left out of the precision SAMPLE that people label.
SAMPLE_EXCLUDED_DIRS = {"test", "tests", "__tests__", "spec", "specs", "selftest", "testdata", "fixtures",
                        "benchmark", "benchmarks", "bench", "testing", "tap", "test-d", "examples", "example",
                        "cookbook", "demo", "demos", "samples"}
_TEST_NAME = re.compile(r"(^test_.*\.py$|_test\.py$|^conftest\.py$|\.(test|spec)\.[cm]?[jt]sx?$)", re.IGNORECASE)
_TEST_NAME_JAVA = re.compile(r"(Tests?\.java$|^Test[A-Z0-9_].*\.java$)")      # case-sensitive: Latest.java is not a test


def is_sampleable(finding, language):
    """True when a finding may go into the precision sample: its file has the language's extension and is not
    test, benchmark or fixture code."""
    path = str(finding.get("file") or "").replace("\\", "/")
    name = path.rsplit("/", 1)[-1]
    if os.path.splitext(name)[1].lower() not in EXTENSIONS[language]:
        return False
    if any(part.lower() in SAMPLE_EXCLUDED_DIRS for part in path.split("/")[:-1]):
        return False
    return not (_TEST_NAME.search(name) or _TEST_NAME_JAVA.search(name))


def sample_findings(per_repo, n=SAMPLE_PER_LANGUAGE, seed=SAMPLE_SEED):
    """Pick n findings, spread over the repos so one noisy repo cannot fill the sample.

    per_repo: {repo name: [finding, ...]}. Round-robin over the repos in a seeded random order. If there are
    fewer than n findings all of them are returned. Returns [(repo, finding)].
    """
    rng = random.Random(seed)
    pools = {}
    for name in sorted(per_repo):
        items = list(per_repo[name])
        rng.shuffle(items)
        if items:
            pools[name] = items
    order = sorted(pools)
    rng.shuffle(order)
    picked = []
    while len(picked) < n and any(pools.values()):
        for name in order:
            if pools[name] and len(picked) < n:
                picked.append((name, pools[name].pop()))
    return picked


def _hints(directory, language):
    """Lines that mention crypto words, found with a plain keyword search that does not use the scanner's patterns."""
    out = []
    exts = EXTENSIONS[language]
    for dirpath, dirnames, filenames in os.walk(directory):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            if os.path.splitext(name)[1].lower() not in exts:
                continue
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, directory).replace(os.sep, "/")
            try:
                if os.path.getsize(path) > 1_000_000 or _looks_minified(path):
                    continue
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    for n, line in enumerate(f, 1):
                        low = line.lower()
                        if any(w in low for w in HINT_WORDS):
                            out.append("%s:%d: %s" % (rel, n, line.strip()[:140]))
            except OSError:
                continue
    return out


def cmd_sample(corpus, repos_dir=REPOS_DIR, eval_dir=EVAL_DIR, labels_dir=LABELS_DIR):
    os.makedirs(labels_dir, exist_ok=True)
    written = []
    for lang in LANGUAGES:
        per_repo, dirs = {}, {}
        for entry in corpus["repos"]:
            if entry["language"] != lang:
                continue
            path = os.path.join(eval_dir, entry["name"] + ".json")
            if not os.path.exists(path):
                print("  WARNING %s: no findings file (run `python evaluate.py run` first)" % entry["name"])
                continue
            with open(path, encoding="utf-8") as f:
                per_repo[entry["name"]] = [fd for fd in json.load(f)["findings"] if is_sampleable(fd, lang)]
            dirs[entry["name"]] = repo_dir(entry, repos_dir)
        picked = sample_findings(per_repo)
        if len(picked) < SAMPLE_PER_LANGUAGE:
            print("  WARNING %s: only %d findings to sample (need %d)" % (lang, len(picked), SAMPLE_PER_LANGUAGE))
        path = os.path.join(labels_dir, "precision_%s.csv" % lang)
        with open(path, "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=PRECISION_FIELDS)
            w.writeheader()
            for i, (name, fd) in enumerate(picked, 1):
                w.writerow({"id": "%s-%03d" % (SHORT[lang], i), "repo": name, "file": fd["file"], "line": fd["line"],
                            "language": lang, "primitive": fd["primitive"], "pattern_id": fd["pattern_id"],
                            "snippet": (fd.get("snippet") or "")[:200],
                            "context": _context(dirs[name], fd["file"], fd["line"])})
        written.append(path)
        for entry in corpus["repos"]:
            if entry["language"] != lang or not entry.get("recall_annotate"):
                continue
            d = repo_dir(entry, repos_dir)
            if not os.path.isdir(d):
                continue
            path = os.path.join(labels_dir, "recall_%s.csv" % entry["name"])
            if not os.path.exists(path):          # never overwrite work somebody already did
                with open(path, "w", encoding="utf-8", newline="") as f:
                    csv.DictWriter(f, fieldnames=RECALL_FIELDS).writeheader()
            hints = _hints(d, lang)
            hint_path = os.path.join(labels_dir, "recall_%s_hints.txt" % entry["name"])
            with open(hint_path, "w", encoding="utf-8", newline="\n") as f:
                f.write("# Keyword hits (NOT the scanner's output). Read the code yourself; these only help you start.\n")
                f.write("# %d hit(s)%s\n" % (len(hints), ", first %d shown" % MAX_HINTS if len(hints) > MAX_HINTS else ""))
                f.write("\n".join(hints[:MAX_HINTS]) + "\n")
            written += [path, hint_path]
    return written


# ---------------------------------------------------------------- scoring

def wilson(successes, total, z=1.96):
    """95% Wilson score interval for a proportion. Returns (low, high); (0, 1) when total is 0."""
    if total == 0:
        return 0.0, 1.0
    p = successes / total
    denom = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denom
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def _yes(value):
    return str(value or "").strip().lower() in ("yes", "y", "true", "1")


def _no(value):
    return str(value or "").strip().lower() in ("no", "n", "false", "0")


def score_precision(rows):
    """rows: dicts read from precision sheets. unsure / blank rows are not counted but are reported."""
    out = {}
    for lang in LANGUAGES:
        sub = [r for r in rows if r.get("language") == lang]
        real = sum(1 for r in sub if _yes(r.get("is_real_crypto")))
        fake = sum(1 for r in sub if _no(r.get("is_real_crypto")))
        judged = real + fake
        p_ok = [r for r in sub if _yes(r.get("is_real_crypto")) and str(r.get("purpose_correct", "")).strip()]
        purpose_right = sum(1 for r in p_ok if _yes(r.get("purpose_correct")))
        out[lang] = {"sampled": len(sub), "judged": judged, "real": real, "unlabelled_or_unsure": len(sub) - judged,
                     "precision": (real / judged) if judged else None, "ci95": wilson(real, judged),
                     "purpose_checked": len(p_ok), "purpose_correct": purpose_right}
    real = sum(v["real"] for v in out.values())
    judged = sum(v["judged"] for v in out.values())
    out["all"] = {"sampled": sum(v["sampled"] for v in out.values()), "judged": judged, "real": real,
                  "precision": (real / judged) if judged else None, "ci95": wilson(real, judged)}
    return out


def score_recall(truth_rows, findings, tolerance=RECALL_LINE_TOLERANCE):
    """truth_rows: hand-annotated {file, line}. A truth entry is found when the scanner has a finding in the same
    file within `tolerance` lines. Returns (found, total, missed rows)."""
    by_file = {}
    for f in findings:
        by_file.setdefault(f["file"], []).append(int(f["line"]))
    found, missed = 0, []
    for t in truth_rows:
        try:
            line = int(str(t["line"]).strip())
        except (KeyError, ValueError):
            continue
        if any(abs(line - n) <= tolerance for n in by_file.get(str(t.get("file", "")).strip(), [])):
            found += 1
        else:
            missed.append(t)
    return found, found + len(missed), missed


def _read_csv(path):
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def cmd_score(corpus, eval_dir=EVAL_DIR, labels_dir=LABELS_DIR, md=METRICS_MD):
    precision_rows = []
    for lang in LANGUAGES:
        path = os.path.join(labels_dir, "precision_%s.csv" % lang)
        newer = os.path.join(labels_dir, "precision_%s_v2.csv" % lang)      # a later sample replaces the first one
        if os.path.exists(newer):
            path = newer
        if os.path.exists(path):
            precision_rows += _read_csv(path)
    prec = score_precision(precision_rows)
    recall = {}
    for lang in LANGUAGES:
        found = total = 0
        repos = []
        for entry in corpus["repos"]:
            if entry["language"] != lang or not entry.get("recall_annotate"):
                continue
            sheet = os.path.join(labels_dir, "recall_%s.csv" % entry["name"])
            local = os.path.join(eval_dir, entry["name"] + ".json")
            if not (os.path.exists(sheet) and os.path.exists(local)):
                continue
            truth = [r for r in _read_csv(sheet) if str(r.get("file", "")).strip()]
            with open(local, encoding="utf-8") as f:
                fnd = json.load(f)["findings"]
            a, b, _missed = score_recall(truth, fnd)
            found, total = found + a, total + b
            repos.append("%s (%d/%d)" % (entry["name"], a, b))
        recall[lang] = {"found": found, "annotated": total, "recall": (found / total) if total else None,
                        "ci95": wilson(found, total), "repos": repos}
    lines = ["# Independent precision and recall", "",
             "Precision = findings a person judged to be real crypto usage / findings judged (sample per language). "
             "Recall = hand-annotated usages the scanner also reports (same file, within %d lines) / annotated usages. "
             "Intervals are 95%% Wilson intervals: with ~30 labels they are wide, and that is part of the result." %
             RECALL_LINE_TOLERANCE, "",
             "| Language | Sampled | Judged | Precision | 95% CI | Unsure/blank | Purpose correct |",
             "|---|---:|---:|---:|---|---:|---|"]
    for lang in LANGUAGES + ("all",):
        v = prec[lang]
        pr = "n/a" if v["precision"] is None else "%.1f%%" % (100 * v["precision"])
        ci = "-" if v["precision"] is None else "%.0f-%.0f%%" % (100 * v["ci95"][0], 100 * v["ci95"][1])
        pur = "%d/%d" % (v.get("purpose_correct", 0), v.get("purpose_checked", 0)) if lang != "all" else ""
        lines.append("| %s | %d | %d | %s | %s | %s | %s |" % (
            lang, v["sampled"], v["judged"], pr, ci, v.get("unlabelled_or_unsure", ""), pur))
    lines += ["", "| Language | Annotated usages | Found by scanner | Recall | 95% CI | Repos |", "|---|---:|---:|---:|---|---|"]
    for lang in LANGUAGES:
        v = recall[lang]
        rc = "n/a" if v["recall"] is None else "%.1f%%" % (100 * v["recall"])
        ci = "-" if v["recall"] is None else "%.0f-%.0f%%" % (100 * v["ci95"][0], 100 * v["ci95"][1])
        lines.append("| %s | %d | %d | %s | %s | %s |" % (lang, v["annotated"], v["found"], rc, ci, ", ".join(v["repos"]) or "-"))
    p_all = prec["all"]["precision"]
    verdict = ("not measured yet" if p_all is None else
               ("meets" if p_all > TARGET else "does NOT meet") + " the >%d%% precision target (%.1f%% overall)" % (
                   100 * TARGET, 100 * p_all))
    lines += ["", "Overall the scanner %s. Report this number as it is." % verdict, ""]
    if os.path.exists(os.path.join(labels_dir, "precision_python_v2.csv")):
        lines += ["Python precision is the SECOND sample (`data/labels/precision_python_v2.csv`, new draws, Week 2 detector fixes on, "
                  "labels written by an AI and still to be reviewed by a person). The first sample (40.0%, 12 of 30) is history: "
                  "see `docs/python_precision_v2.md`.", ""]
    os.makedirs(os.path.dirname(md), exist_ok=True)
    with open(md, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))
    return {"precision": prec, "recall": recall}


# ---------------------------------------------------------------- command line

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("command", choices=["check", "pin", "fetch", "classify", "run", "web", "sample", "score"])
    ap.add_argument("--corpus", default=CORPUS_PATH)
    ap.add_argument("--repos-dir", default=REPOS_DIR)
    ap.add_argument("--time-limit", type=float, default=600, help="seconds per repo for `run` (default 600)")
    args = ap.parse_args(argv)
    corpus = load_corpus(args.corpus)

    if args.command == "check":
        measured = None
        if os.path.exists(EVAL_JSON):
            with open(EVAL_JSON, encoding="utf-8") as f:
                measured = {r["repo"]: r["loc"] for r in json.load(f)["rows"]}
        problems = check_corpus(corpus, measured)
        print("\n".join("  - " + p for p in problems) or "  corpus OK")
        return 1 if problems else 0
    if args.command == "pin":
        n = 0
        try:
            n = pin(corpus)
        except KeyboardInterrupt:
            print("\ninterrupted: keeping the SHAs pinned so far")
        finally:
            save_corpus(corpus, args.corpus)       # progress is never lost; run `pin` again for the rest
        left = [r["name"] for r in corpus["repos"] if not r.get("sha")]
        print("pinned %d repo(s) this run; saved %s%s" % (n, args.corpus, ("; still missing: " + ", ".join(left)) if left else ""))
        return 0 if not left else 1
    if args.command == "fetch":
        failed = fetch(corpus, args.repos_dir)
        return 1 if failed else 0
    if args.command == "classify":
        if not os.path.exists(EVAL_JSON):
            print("  run `python evaluate.py run` first (it measures the LOC)")
            return 1
        with open(EVAL_JSON, encoding="utf-8") as f:
            measured = {r["repo"]: r["loc"] for r in json.load(f)["rows"]}
        for name, old, new in classify(corpus, measured):
            print("  %-24s %s -> %s" % (name, old, new))
        save_corpus(corpus, args.corpus)
        return 0
    if args.command == "run":
        rows, missing = cmd_run(corpus, args.repos_dir, time_limit=args.time_limit)
        print("wrote %s and %s (%d repos, %d not fetched)" % (EVAL_MD, EVAL_JSON, len(rows), len(missing)))
        return 1 if missing else 0
    if args.command == "web":
        results = cmd_web(corpus)
        return 1 if any(r["status"] != "ok" or r.get("same_as_local") is False for r in results) else 0
    if args.command == "sample":
        for path in cmd_sample(corpus, args.repos_dir):
            print("  wrote", os.path.relpath(path, ROOT))
        return 0
    cmd_score(corpus)
    print(open(METRICS_MD, encoding="utf-8").read())
    return 0


if __name__ == "__main__":
    sys.exit(main())
