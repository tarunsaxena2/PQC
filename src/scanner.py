#!/usr/bin/env python3
"""
scanner.py - Stage 1 of the PQC Migration Advisor pipeline.

Day 1 scope: RSA signature detection.
(ECC / AES / SHA signatures are added in Week 1, Day 3.)

Usage:
    python src/scanner.py <path-to-repo> [--out outputs/findings.json]
"""
import argparse
import json
import os
import re
import sys
from collections import Counter

SCANNER_VERSION = "0.4.0"

# Day 4: smarter key-size extraction lives in its own module
try:
    from key_size import extract_key_info
    from finding import finalize, default_project
    from finding_filters import is_test_dir, without_import_findings, refine_python_findings, library_rule_in_wrong_language
except ImportError:
    from src.key_size import extract_key_info
    from src.finding import finalize, default_project
    from src.finding_filters import is_test_dir, without_import_findings, refine_python_findings, library_rule_in_wrong_language

SCAN_EXTENSIONS = {
    ".py", ".java", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".c", ".cpp", ".h", ".go", ".rs",
    ".php", ".rb", ".cs", ".sh", ".pem", ".key", ".pub",
}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "build", "dist"}
MAX_FILE_BYTES = 1_000_000

# Each pattern: id, regex, description, confidence, keygen (does it create a key?)
RSA_PATTERNS = [
    # --- Key generation (key size can usually be extracted) ---
    {"id": "RSA-GEN-PYCRYPTODOME",
     "regex": r"\bRSA\.generate\s*\(\s*(?P<bits>\d+)?",
     "desc": "RSA key generation (PyCryptodome)", "confidence": "high", "keygen": True},
    {"id": "RSA-GEN-CRYPTOGRAPHY",
     "regex": r"\brsa\.generate_private_key\s*\(",
     "desc": "RSA key generation (cryptography lib)", "confidence": "high", "keygen": True},
    {"id": "RSA-GEN-PYTHON-RSA",
     "regex": r"\brsa\.newkeys\s*\(\s*(?P<bits>\d+)?",
     "desc": "RSA key generation (python-rsa)", "confidence": "high", "keygen": True},
    {"id": "RSA-GEN-JAVA",
     "regex": r'KeyPairGenerator\.getInstance\(\s*"RSA"',
     "desc": "RSA key generation (Java KeyPairGenerator)", "confidence": "high", "keygen": True},
    {"id": "RSA-GEN-OPENSSL-CLI",
     "regex": r"openssl\s+genrsa(?:\s+-\w+)*\s+(?P<bits>\d+)",
     "desc": "RSA key generation (openssl genrsa)", "confidence": "high", "keygen": True},
    {"id": "RSA-GEN-SSHKEYGEN",
     "regex": r"ssh-keygen\s+.*-t\s+rsa",
     "desc": "RSA key generation (ssh-keygen)", "confidence": "high", "keygen": True},

    # --- Library imports ---
    {"id": "RSA-IMPORT-PYCRYPTODOME",
     "regex": r"from\s+Crypto(?:dome)?\.PublicKey\s+import\s+.*\bRSA\b",
     "desc": "Imports RSA from PyCryptodome", "confidence": "medium", "keygen": False},
    {"id": "RSA-IMPORT-PYTHON-RSA",
     "regex": r"^\s*import\s+rsa\b",
     "desc": "Imports python-rsa library", "confidence": "medium", "keygen": False},
    {"id": "RSA-IMPORT-CRYPTOGRAPHY",
     "regex": r"from\s+cryptography\.hazmat\.primitives\.asymmetric\s+import\s+.*\brsa\b",
     "desc": "Imports rsa from cryptography lib", "confidence": "medium", "keygen": False},
    {"id": "RSA-CIPHER-JAVA",
     "regex": r'Cipher\.getInstance\(\s*"RSA',
     "desc": "RSA cipher usage (Java Cipher)", "confidence": "high", "keygen": False},

    # --- Textbook / hand-rolled RSA ---
    {"id": "RSA-MANUAL-PRIME",
     "regex": r"\bgetPrime\s*\(\s*(?P<bits>\d+)?",
     "desc": "Prime generation, possible hand-rolled RSA key",
     "confidence": "medium", "keygen": True},
    {"id": "RSA-MANUAL-PHI",
     "regex": r"\b(?:phi|totient)\w*\s*=\s*\(?\s*p\s*-\s*1\s*\)?\s*\*\s*\(?\s*q\s*-\s*1",
     "desc": "Euler totient (p-1)(q-1), textbook RSA key setup",
     "confidence": "high", "keygen": False},
    {"id": "RSA-MANUAL-MODULUS",
     "regex": r"^\s*(?:n|modulus)\s*=\s*p\s*\*\s*q\s*(?:#.*)?$",
     "desc": "RSA modulus n = p * q, textbook RSA key setup",
     "confidence": "high", "keygen": False},
    {"id": "RSA-MANUAL-MODINV",
     "regex": r"\bpow\s*\(\s*\w+\s*,\s*-1\s*,",
     "desc": "Modular inverse via pow(e,-1,phi), private-exponent computation",
     "confidence": "medium", "keygen": False},
    {"id": "RSA-MODEXP",
     "regex": r"\bpow\s*\((?!\s*\w+\s*,\s*-1\s*,).+,.+,.+\)",
     "desc": "3-argument modular exponentiation, possible textbook RSA encrypt/decrypt",
     "confidence": "low", "keygen": False},
    {"id": "RSA-MANUAL-PRIME-LIB",
     "regex": r"(?<!def )\b(?:randprime|nextprime|generate_prime)\s*\(\s*(?:2\s*\*\*\s*\d+\s*,\s*2\s*\*\*\s*(?P<bits>\d+))?",
     "desc": "Prime generation via library helper, possible hand-rolled RSA key",
     "confidence": "medium", "keygen": True},
    # Week 2 Day 2 fix (found by cross-check Check B): r_channel_stego.py picks its
    # RSA primes with sympy isprime(), e.g. primes = [p for p in range(2, 40) if isprime(p)].
    # The older prime patterns (getPrime / randprime / nextprime) never matched this
    # style, so the prime-selection step went unflagged (phi and modular-inverse lines in that
    # file were already caught). Confidence is "low" because
    # isprime() is a generic helper that can also appear in non-crypto code.
    {"id": "RSA-MANUAL-PRIME-ISPRIME",
     "regex": r"(?<!def )\bisprime\s*\(",
     "desc": "Primality test used to pick primes, possible hand-rolled (tiny) RSA key",
     "confidence": "low", "keygen": False},
    {"id": "RSA-MANUAL-INVFUNC",
     "regex": r"\b(?:mod_inverse|modinv|modinverse|invmod|inverse_mod|number\.inverse|gmpy2\.invert)\s*\(",
     "desc": "Modular inverse helper call, private-exponent computation",
     "confidence": "medium", "keygen": False},
    {"id": "RSA-MANUAL-MODPOW-OP",
     "regex": r"\(?\s*[A-Za-z_]\w*\s*\*\*\s*[A-Za-z_]\w*\s*\)?\s*%\s*[A-Za-z_]\w*",
     "desc": "(x ** k) % n, textbook modular exponentiation without pow()",
     "confidence": "low", "keygen": False},
    {"id": "RSA-PUBLIC-EXP",
     "regex": r"\b(?:65537|0x10001)\b",
     "desc": "Common RSA public exponent e = 65537",
     "confidence": "low", "keygen": False},

    # --- Key material ---
    {"id": "RSA-PEM-KEY",
     "regex": r"-----BEGIN (?:RSA )?(?:PRIVATE|PUBLIC) KEY-----",
     "desc": "PEM-encoded RSA key material", "confidence": "high", "keygen": False},
]

# Day 3: the remaining primitives (ECC/DSA/DH/AES/SHA) come from a separate file
try:
    from extra_patterns import EXTRA_PATTERNS
except ImportError:
    from src.extra_patterns import EXTRA_PATTERNS

# The older RSA patterns had no "primitive" key, so tag all of them with "RSA" now
for _p in RSA_PATTERNS:
    _p.setdefault("primitive", "RSA")

# The scanner now runs on this single list: RSA + everything else
ALL_PATTERNS = RSA_PATTERNS + EXTRA_PATTERNS

# Compile each regex once (recompiling on every line is slow)
for _p in ALL_PATTERNS:
    _p["compiled"] = re.compile(_p["regex"])


LANGUAGE_BY_EXT = {
    ".py": "python", ".java": "java", ".js": "javascript", ".ts": "typescript",
    ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript", ".tsx": "typescript",
    ".c": "c", ".cpp": "cpp", ".h": "c", ".go": "go", ".rs": "rust",
    ".php": "php", ".rb": "ruby", ".cs": "csharp", ".sh": "shell",
    ".pem": "key-file", ".key": "key-file", ".pub": "key-file",
}

DETECTORS = {}  # extension -> list of detect(rel_path, text) functions


def register(ext, fn):
    """Attach a detector function to a file extension."""
    DETECTORS.setdefault(ext, []).append(fn)


def detect_regex(rel_path, text, mask=None):
    """The regex detector. `mask` (a PyMask) hides matches inside comments/strings."""
    lines = text.splitlines()
    findings = []
    for idx, line in enumerate(lines):
        for pat in ALL_PATTERNS:
            m = pat["compiled"].search(line)
            if not m:
                continue
            if mask is not None and mask.hides(idx + 1, m.start(), pat["id"]):
                continue
            findings.append({
                "file": rel_path,
                "line": idx + 1,
                "primitive": pat["primitive"],
                "pattern_id": pat["id"],
                "description": pat["desc"],
                "confidence": pat["confidence"],
                **extract_key_info(lines, idx, m, pat),
                "snippet": line.strip()[:200],
            })
    return findings


def detect_python(rel_path, text):
    """Python: regex detector plus AST detector (AST only adds, never removes).

    If the file does not parse (py2, syntax error) detect_ast returns None and
    the result is exactly the regex result.
    """
    try:
        from ast_detector import detect_ast, merge_ast_into_regex, refine_unknown_sizes
    except ImportError:
        from src.ast_detector import detect_ast, merge_ast_into_regex, refine_unknown_sizes
    try:
        from py_mask import LazyPyMask
    except ImportError:
        from src.py_mask import LazyPyMask
    found = detect_regex(rel_path, text, LazyPyMask(text))   # not comments / docstrings / prose
    merged = merge_ast_into_regex(found, detect_ast(rel_path, text))
    try:                                    # Week 5: more API calls, read through the syntax tree (adds only)
        from py_api_rules import detect_api_rules
    except ImportError:
        from src.py_api_rules import detect_api_rules
    if not os.environ.get("PQC_DISABLE_API_RULES"):         # =1 reproduces the numbers from before the Week 5 rules
        merged = merge_ast_into_regex(merged, detect_api_rules(rel_path, text))
    refine_unknown_sizes(text, merged)      # Day 4: constant propagation
    try:
        from flags import apply_python_flags
    except ImportError:
        from src.flags import apply_python_flags
    apply_python_flags(text, merged)        # Day 12: edge-case flags
    return merged


# Every extension keeps the regex detector; Python also gets the AST detector.
def detect_java_file(rel_path, text):
    """Java: the dedicated detector (Day 7) replaces the generic regex one."""
    try:
        from java_detector import detect_java
    except ImportError:
        from src.java_detector import detect_java
    return detect_java(rel_path, text)


def detect_js_file(rel_path, text):
    """JavaScript / TypeScript: the dedicated detector (Day 9)."""
    try:
        from js_detector import detect_js
    except ImportError:
        from src.js_detector import detect_js
    return detect_js(rel_path, text)


_DEDICATED = {".py": detect_python, ".java": detect_java_file}
_DEDICATED.update({e: detect_js_file for e in (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx")})
for _ext in SCAN_EXTENSIONS:
    register(_ext, _DEDICATED.get(_ext, detect_regex))


def scan_file(path, root, skip_python_imports=False, refine_python=False):
    """Scan one file and return a list of finding dicts.

    skip_python_imports: for a .py file, drop findings on lines that only import a module (see finding_filters.py)."""
    # Skip oversized or unreadable files so one bad file cannot stop the scan.
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return []
        # errors="ignore": an odd encoding must not crash the scan.
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.read().splitlines()
    except OSError:
        return []

    # Forward slashes keep paths identical on Windows and Linux, so
    # findings.json does not change between machines.
    rel_path = os.path.relpath(path, root).replace(os.sep, "/")
    text = "\n".join(lines)
    findings = []
    for fn in DETECTORS.get(os.path.splitext(path)[1].lower(), []):
        findings.extend(fn(rel_path, text))
    if skip_python_imports and path.lower().endswith(".py"):
        findings = without_import_findings(findings, text)
    if refine_python:                      # Week 2 Day 2: drop or relabel what the false-positive audit proved wrong
        if path.lower().endswith(".py"):
            findings = refine_python_findings(findings, text, rel_path)
        else:
            findings = [f for f in findings if not library_rule_in_wrong_language(f, rel_path)]
    # Contract fields every finding carries (later steps fill the real values).
    lang = LANGUAGE_BY_EXT.get(os.path.splitext(path)[1].lower(), "unknown")
    project = default_project(root)
    try:
        from purpose import tag_purpose
    except ImportError:
        from src.purpose import tag_purpose
    try:
        from flags import apply_basic_flags
    except ImportError:
        from src.flags import apply_basic_flags
    for f in findings:
        tag_purpose(f)
        finalize(f, project=project, language=lang)
    apply_basic_flags(findings)            # idempotent; covers every language
    return findings


def scan_path(root):
    """Backward-compatible wrapper: scan() and return only the findings list."""
    return scan(root).findings


import time
from dataclasses import dataclass, field


@dataclass
class ScanOptions:
    """Filters for scan(). Defaults match the old scan_path() behaviour."""
    max_file_bytes: int = MAX_FILE_BYTES
    skip_dirs: set = field(default_factory=lambda: set(SKIP_DIRS))
    skip_minified: bool = True
    time_limit_seconds: float = 60.0     # Day 28: stop a long scan and return what was found (None = no limit)
    # Week 2 filters (src/finding_filters.py). Off here so every existing result is unchanged; the web app turns them on.
    skip_test_dirs: bool = False         # do not scan tests/, fixtures/, mocks/ ... folders below the scan root
    skip_python_imports: bool = False    # a Python line that only imports a module is not a finding
    refine_python: bool = False          # Week 2 Day 2: audit-based rule fixes (finding_filters.refine_python_findings)


@dataclass
class ScanResult:
    """What scan() returns: findings plus simple scan statistics."""
    findings: list
    files_scanned: int = 0
    files_skipped: int = 0
    errors: list = field(default_factory=list)
    seconds: float = 0.0
    patches: list = field(default_factory=list)    # patch_core.Patch per finding (scan_service.build_patches)
    sources: dict = field(default_factory=dict)    # {relative path: original text} of the files those patches change
    timed_out: bool = False                        # True when ScanOptions.time_limit_seconds stopped the scan early


def _looks_minified(path):
    """True for *.min.js style names or a huge first line in .js/.ts files."""
    name = os.path.basename(path).lower()
    if ".min." in name or name.endswith((".bundle.js", ".chunk.js")):
        return True
    if os.path.splitext(name)[1] not in (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"):
        return False
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            head = f.read(4096)
    except OSError:
        return False
    return len(head.split("\n", 1)[0]) > 1000


def scan(path, options=None):
    """Scan a folder or file and return a ScanResult (findings + stats)."""
    opts = options or ScanOptions()
    start = time.time()
    root = os.path.abspath(path)
    res = ScanResult(findings=[])
    if not os.path.exists(root):
        res.errors.append("path not found: " + str(path))
        return res
    if os.path.isfile(root):
        todo = [(root, os.path.dirname(root))]
    else:
        todo = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in opts.skip_dirs
                           and not (opts.skip_test_dirs and is_test_dir(d))]
            for name in sorted(filenames):
                if os.path.splitext(name)[1].lower() in SCAN_EXTENSIONS:
                    todo.append((os.path.join(dirpath, name), root))
    java_token = None
    java_files = [f for f, _ in todo if f.lower().endswith(".java")]
    if java_files:                         # cross-file constants (Day 8)
        try:
            import java_detector as _jd
        except ImportError:
            from src import java_detector as _jd
        java_token = _jd.use_index(_jd.build_index(java_files))
    scanned = []                           # files that were really scanned (not skipped)
    for done, (fpath, base) in enumerate(todo):
        if opts.time_limit_seconds and time.time() - start > opts.time_limit_seconds:
            res.timed_out = True
            res.files_skipped += len(todo) - done
            res.errors.append("Scan stopped after %g seconds: %d of %d files were not scanned, so the results are "
                              "partial. Scan a smaller folder or a single module." % (
                                  opts.time_limit_seconds, len(todo) - done, len(todo)))
            break
        try:
            too_big = os.path.getsize(fpath) > opts.max_file_bytes
        except OSError as e:
            res.errors.append(str(e))
            res.files_skipped += 1
            continue
        if too_big or (opts.skip_minified and _looks_minified(fpath)):
            res.files_skipped += 1
            continue
        res.findings.extend(scan_file(fpath, base, skip_python_imports=opts.skip_python_imports,
                                   refine_python=opts.refine_python))
        res.files_scanned += 1
        scanned.append((fpath, base))
    if java_token is not None:
        _jd.reset_index(java_token)
    # Stable, readable order for tables and exports.
    res.findings.sort(key=lambda f: (f["file"], f["line"], f["pattern_id"]))
    if res.findings:                       # Day 13: who calls the code around each finding
        try:
            try:
                from callgraph import attach_callers
            except ImportError:
                from src.callgraph import attach_callers
            attach_callers(res.findings, [(fp, os.path.relpath(fp, b).replace(os.sep, "/")) for fp, b in scanned])
        except Exception as exc:           # never let the extra analysis break a scan
            res.errors.append("Caller analysis skipped: %s" % exc)
    res.seconds = round(time.time() - start, 3)
    return res


def build_report(root, findings):
    """Wrap a list of findings in the report dict that is saved as JSON.

    Args:
        root: Folder (or file) that was scanned; stored as an absolute path.
        findings: List of finding dicts returned by scan_path().

    Returns:
        Dict with scanner_version, scan_root, a summary (total findings,
        files with findings, counts by pattern and by primitive) and the
        findings themselves.
    """
    return {
        "scanner_version": SCANNER_VERSION,
        "scan_root": os.path.abspath(root),
        "summary": {
            "total_findings": len(findings),
            "files_with_findings": len({f["file"] for f in findings}),
            "by_pattern": dict(Counter(f["pattern_id"] for f in findings)),
            "by_primitive": dict(Counter(f["primitive"] for f in findings)),
        },
        "findings": findings,
    }


def main():
    """Command-line entry point: scan a path, print a summary, optionally save.

    Usage: python src/scanner.py <path> [--out findings.json]

    Returns:
        0 on success, 1 if the path does not exist (used as the exit code).
    """
    parser = argparse.ArgumentParser(
        description="Scan a codebase for quantum-vulnerable crypto (RSA).")
    parser.add_argument("path", help="Directory or file to scan")
    parser.add_argument("--out", help="Write findings JSON to this path")
    args = parser.parse_args()

    # Fail early with a clear message and a non-zero exit code.
    if not os.path.exists(args.path):
        print(f"error: path not found: {args.path}", file=sys.stderr)
        return 1

    # Scan, then print a short human-readable summary.
    report = build_report(args.path, scan_path(args.path))
    s = report["summary"]
    print(f"Scanned: {report['scan_root']}")
    print(f"Findings: {s['total_findings']} in {s['files_with_findings']} file(s)")
    print("By primitive: " + ", ".join(f"{k}={v}" for k, v in sorted(s["by_primitive"].items())))
    for pid, n in sorted(s["by_pattern"].items()):
        print(f"  {pid}: {n}")

    # Optional: also save the full report as JSON (parent folders are created).
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"Saved -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
