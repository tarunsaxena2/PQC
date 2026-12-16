"""
plan.py - findings -> reviewable patch items (a dry run: nothing on disk is changed).

One item per (file, level). Item id = "<file>#<A|B|C>". Python files get Level A (libcst), Level B (hybrid KEM) and
Level C (suggestions); a file in another language gets one Level C item (automatic migration is Python-only here).

    items = build_plan(root, findings)          findings: dicts with id, file, line, algo, usage_purpose, language, rule_id
    generate_b(text, file, findings)            the Level B rewrite of one file's text (also used when applying)
"""
import ast
import os
import sys

_SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)
import patch_core as core  # noqa: E402
import patcher  # noqa: E402

from . import LEVELS  # noqa: E402
from .hybrid_helper import COMPARE, DEPS, HELPER_NAME, HYBRID_HELPER_SOURCE  # noqa: E402

try:                                   # libcst needs a Python version it has wheels for; without it only Levels B and C work
    from .aes_fix import fix_aes
    from .hash_fix import fix_hashes
    LIBCST_ERROR = ""
except ImportError as exc:
    fix_aes = fix_hashes = None
    LIBCST_ERROR = str(exc)

MAX_TEXT = 100_000            # before/after are only returned for files up to this size (the diff always is)
B_KINDS = {("RSA", "encrypt"), ("RSA", "decrypt"), ("ECC", "key-agreement"), ("DH", "key-agreement")}
SIGNATURE_PURPOSES = ("sign", "verify")

SIGNATURE_TEXT = ("Signatures are not a drop-in swap. Replace with ML-DSA-65 (FIPS 204): the signature grows from about 64 bytes "
                  "(ECDSA P-256) to 3309 bytes and the public key from 32-65 bytes to 1952 bytes, so message formats, "
                  "database columns and size limits must change. No automatic patch is generated.")
GENERIC_TEXT = {
    "RSA": "RSA is broken by Shor's algorithm. Use ML-KEM-768 (hybrid with X25519) for key exchange and ML-DSA-65 for signatures.",
    "ECC": "Elliptic curves are broken by Shor's algorithm. Use ML-KEM-768 (hybrid with X25519) for key exchange and ML-DSA-65 for signatures.",
    "DH": "Diffie-Hellman is broken by Shor's algorithm. Use ML-KEM-768 (hybrid with X25519) for key exchange.",
    "DSA": "DSA is broken by Shor's algorithm. Use ML-DSA-65 for signatures.",
    "SHA": "SHA-1 and MD5 are broken for collisions today. Use SHA-256 or SHA-3 where the hash protects something.",
    "MD5": "MD5 is broken for collisions today. Use SHA-256 or SHA-3 where the hash protects something.",
    "AES": "Use a 256-bit AES key and an authenticated mode (GCM) so Grover's algorithm leaves a safe margin.",
}


def notices():
    """Plain-language problems that limit the plan (shown on the Migrate page)."""
    if LIBCST_ERROR:
        return ["Level A patches are unavailable: libcst could not be imported (%s). Run: pip install libcst. "
                "If that fails on a very new Python, use Python 3.12 or 3.13." % LIBCST_ERROR]
    return []


def read_text(path):
    """The text of a Python file with its line endings kept; None when it is not UTF-8."""
    try:
        with open(path, encoding="utf-8", newline="") as fh:
            return fh.read()
    except (UnicodeDecodeError, OSError):
        return None


def to_lf(text):
    """(text with \\n only, whether the file used \\r\\n everywhere)."""
    crlf = "\r\n" in text and "\n" not in text.replace("\r\n", "")
    return (text.replace("\r\n", "\n") if crlf else text), crlf


def parses(text):
    try:
        ast.parse(text)
        return True
    except (SyntaxError, ValueError):
        return False


def _engine_finding(f, file):
    return {"project": "", "file": file, "line": int(f["line"]), "language": "python",
            "primitive": f.get("algo"), "usage_purpose": f.get("usage_purpose") or "unknown"}


def is_b_candidate(f):
    return (f.get("algo"), f.get("usage_purpose")) in B_KINDS


def _b_notes(patches):
    """The notes of a Level B patch, rewritten for the hybrid helper (the engine's own notes describe ML-KEM only)."""
    notes = [
        "Level B is a PROTOCOL change, not a drop-in swap: a KEM is not symmetric like ECDH or RSA. The sender runs "
        "kem_encapsulate(peer_ek), keeps the secret and SENDS the ciphertext; the receiver runs kem_decapsulate(dk, ct). "
        "Both sides of the connection must be migrated together.",
        "Hybrid = X25519 + ML-KEM-768: the key is safe if either one holds. Sizes: encapsulation key %d bytes, "
        "ciphertext %d bytes (RSA-2048: %d-byte public key, %d-byte ciphertext; X25519 key: %d bytes)."
        % (COMPARE["hybrid encapsulation key"], COMPARE["hybrid ciphertext"], COMPARE["RSA-2048 public key"],
           COMPARE["RSA-2048 ciphertext"], COMPARE["X25519 public key"]),
        "Create key pairs with pqc_hybrid.generate_keypair() instead of an RSA / EC / DH key pair; stored keys must be regenerated.",
        "A KEM does not authenticate the peer. Keep your certificates or signatures (see the Level C suggestions).",
        "Install: pip install %s. kyber-py is educational pure Python; production should use liboqs, OpenSSL 3.5+ or BouncyCastle."
        % " ".join('"%s"' % d for d in DEPS),
    ]
    for p in patches:
        for n in p.notes:
            if "returns the pair" in n or "kem_ct is a new variable" in n:
                notes.append(n.replace("1088", "1120"))
    seen, out = set(), []
    for n in notes:
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


def generate_b(text, file, findings):
    """Level B rewrite of one Python file. `text` uses \\n. Returns a dict:
        new_text, patches (generated engine Patch objects that were merged), unsupported [(line, note)], added_files {path: text}."""
    candidates = [f for f in findings if is_b_candidate(f)]
    patches = [patcher.generate_patch(_engine_finding(f, file), text) for f in candidates]
    generated, unsupported, edits, imports = [], [], [], []
    for f, p in zip(candidates, patches):
        if p.status != "generated":
            unsupported.append((int(f["line"]), " ".join(p.notes)))
            continue
        mine = [tuple(e) for e in p.edits] or [(p.edit_line or p.line, p.after)]
        try:
            core.apply_edits(text, edits + mine, [])
        except ValueError:
            unsupported.append((int(f["line"]), "Overlaps another patch on the same lines; migrate them one after the other."))
            continue
        edits += mine
        imports += p.imports
        generated.append(p)
    new_text = core.apply_edits(text, edits, imports) if generated else text
    added = {}
    for p in generated:
        for path, _content in p.added_files.items():
            added[path] = HYBRID_HELPER_SOURCE if os.path.basename(path) == HELPER_NAME else _content
    return {"new_text": new_text, "patches": generated, "unsupported": unsupported, "added_files": added}


def _item(file, level, title, **kw):
    base = {"id": "%s#%s" % (file, level), "file": file, "level": level, "level_name": LEVELS[level], "title": title,
            "applicable": level in ("A", "B"), "default_selected": level == "A", "diff": "", "before": None, "after": None,
            "lines": [], "notes": [], "added_files": [], "suggestions": [], "finding_ids": [], "verification": None}
    base.update(kw)
    return base


def _ids(findings, lines):
    wanted = set(lines)
    return [f["id"] for f in findings if f.get("id") is not None and int(f["line"]) in wanted]


def _suggest(line, text, kind="review"):
    return {"line": int(line), "text": text, "kind": kind}


def build_plan(root, findings):
    """The list of patch items for the findings of one scan. Reads files under root; never writes."""
    by_file = {}
    for f in findings:
        by_file.setdefault(f["file"], []).append(f)
    items = []
    for file in sorted(by_file):
        group = sorted(by_file[file], key=lambda f: int(f["line"]))
        if (group[0].get("language") or "").lower() != "python" and not file.lower().endswith(".py"):
            items.append(_item(file, "C", "Suggestions for %s" % file, lines=[int(f["line"]) for f in group],
                               finding_ids=_ids(group, [int(f["line"]) for f in group]),
                               suggestions=[_suggest(f["line"], "Automatic migration is only available for Python files in this version. "
                                                     + GENERIC_TEXT.get(f.get("algo"), "See the recommendation on the finding.")) for f in group]))
            continue
        path = os.path.join(root, *file.split("/"))
        raw = read_text(path)
        if raw is None:
            items.append(_item(file, "C", "Suggestions for %s" % file, lines=[int(f["line"]) for f in group],
                               suggestions=[_suggest(f["line"], "The file could not be read as UTF-8, so no patch was tried.") for f in group]))
            continue
        items += _python_items(file, raw, group)
    return items


def _python_items(file, raw, group):
    text, crlf = to_lf(raw)
    restore = (lambda t: t.replace("\n", "\r\n")) if crlf else (lambda t: t)
    out, suggestions, covered = [], [], set()

    # ---- Level A
    if fix_hashes is None:
        h = type("Empty", (), {"source": text, "patched": [], "skipped": [], "error": ""})()
        a = type("Empty", (), {"source": text, "patched": [], "suggestions": [], "error": ""})()
    else:
        h = fix_hashes(text, file)
        a = fix_aes(h.source, file)
    a_lines = sorted({s.line for s in h.patched} | {s.line for s in a.patched})
    if a.source != text and parses(a.source):
        notes = ["SHA-256 digests are 64 hex characters (SHA-1: 40, MD5: 32): columns, comparisons and stored hashes that use them must be updated.",
                 "Only a key that is created and used in the same scope is lengthened; data encrypted with an older key stays readable only with that key."]
        notes = [n for n, on in ((notes[0], bool(h.patched)), (notes[1], bool(a.patched))) if on]
        reasons = ["line %d: %s (%s)" % (s.line, s.call, s.reason) for s in h.patched] + \
                  ["line %d: %s (%s)" % (s.line, s.what, s.reason) for s in a.patched]
        out.append(_item(file, "A", "Safe fixes in %s" % file, lines=a_lines, notes=notes + reasons,
                         diff=core.unified(text, a.source, file), finding_ids=_ids(group, a_lines),
                         before=text if len(text) <= MAX_TEXT else None, after=a.source if len(a.source) <= MAX_TEXT else None))
        covered |= set(a_lines)
    for s in h.skipped:
        what = "left unchanged" if s.decision == "non-security" else "needs a decision"
        suggestions.append(_suggest(s.line, "%s: %s, %s. If it protects anything (passwords, signatures, tokens) use hashlib.sha256 or SHA-3."
                                    % (s.call, s.reason, what), "left-alone" if s.decision == "non-security" else "review"))
        covered.add(s.line)
    for s in a.suggestions:
        suggestions.append(_suggest(s.line, "%s: %s" % (s.what, s.reason)))
        covered.add(s.line)

    # ---- Level B
    b = generate_b(text, file, group)
    if b["patches"] and parses(b["new_text"]):
        b_lines = sorted({p.line for p in b["patches"]})
        diff = core.unified(text, b["new_text"], file) + "".join(core.new_file_diff(p, c) for p, c in sorted(b["added_files"].items()))
        out.append(_item(file, "B", "Hybrid KEM key exchange in %s" % file, lines=b_lines, notes=_b_notes(b["patches"]), diff=diff,
                         added_files=sorted(b["added_files"]), finding_ids=_ids(group, b_lines),
                         before=text if len(text) <= MAX_TEXT else None, after=b["new_text"] if len(b["new_text"]) <= MAX_TEXT else None))
        covered |= set(b_lines)
    for line, note in b["unsupported"]:
        suggestions.append(_suggest(line, "No automatic hybrid patch for this call shape. %s" % note))
        covered.add(line)

    # ---- Level C: the rest of the findings
    for f in group:
        line = int(f["line"])
        if line in covered:
            continue
        algo, purpose = f.get("algo"), f.get("usage_purpose")
        if purpose in SIGNATURE_PURPOSES and algo in ("RSA", "ECC", "DSA"):
            suggestions.append(_suggest(line, SIGNATURE_TEXT))
        else:
            suggestions.append(_suggest(line, GENERIC_TEXT.get(algo, "See the recommendation on the finding.")))
    if suggestions:
        suggestions.sort(key=lambda s: s["line"])
        lines = sorted({s["line"] for s in suggestions})
        out.append(_item(file, "C", "Suggestions for %s (not applied)" % file, lines=lines, suggestions=suggestions,
                         finding_ids=_ids(group, lines)))
    return out
