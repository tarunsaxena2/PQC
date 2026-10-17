"""
ast_detector.py - Python AST detector (Solo plan, Day 3).

The regex detector looks at one line of text. It misses calls that use an
import alias, e.g.

    from Crypto.PublicKey import RSA as R
    key = R.generate(2048)          # regex looks for "RSA.generate" -> miss

This module parses the file with ast, builds an alias table from the import
statements, resolves every call to its fully-qualified name and matches it
against a table of known crypto APIs. Key sizes are read from literal call
arguments only (constant propagation is Day 4).

detect_ast(rel_path, text) returns None when the file cannot be parsed (py2,
syntax error), so the caller falls back to the regex detector.
"""
import ast
import re

try:
    from astcache import parse as _parse_cached
except ImportError:
    from src.astcache import parse as _parse_cached

try:
    from const_resolver import Resolver
except ImportError:
    from src.const_resolver import Resolver

# Fully-qualified call name -> existing pattern id (descriptions, confidence
# and primitive are taken from the regex pattern table, so reports stay equal).
CALL_TABLE = {
    "Crypto.PublicKey.RSA.generate": "RSA-GEN-PYCRYPTODOME",
    "Cryptodome.PublicKey.RSA.generate": "RSA-GEN-PYCRYPTODOME",
    "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key":
        "RSA-GEN-CRYPTOGRAPHY",
    "rsa.newkeys": "RSA-GEN-PYTHON-RSA",
    "cryptography.hazmat.primitives.asymmetric.ec.generate_private_key":
        "ECC-GEN-CRYPTOGRAPHY",
    "Crypto.PublicKey.ECC.generate": "ECC-GEN-PYCRYPTODOME",
    "Cryptodome.PublicKey.ECC.generate": "ECC-GEN-PYCRYPTODOME",
    "Crypto.Cipher.AES.new": "AES-NEW",
    "Cryptodome.Cipher.AES.new": "AES-NEW",
    "hashlib.sha256": "HASH-SHA2-HASHLIB",
    "hashlib.sha384": "HASH-SHA2-HASHLIB",
    "hashlib.sha512": "HASH-SHA2-HASHLIB",
    "hashlib.sha224": "HASH-SHA2-HASHLIB",
}

# Where the key size sits: (positional index, keyword names).
SIZE_ARGS = {
    "RSA-GEN-PYCRYPTODOME": (0, ("bits",)),
    "RSA-GEN-PYTHON-RSA": (0, ("nbits",)),
    "RSA-GEN-CRYPTOGRAPHY": (1, ("key_size",)),
}
MIN_BITS, MAX_BITS = 8, 16384
# Every aliased call starts from an import that names one of these top-level modules.
_API_ROOTS = re.compile(r"\b(?:%s)\b" % "|".join(sorted({k.split(".")[0] for k in CALL_TABLE})))


def _pattern_index():
    """pattern id -> pattern dict, imported lazily (avoids a circular import)."""
    try:
        import scanner
    except ImportError:
        from src import scanner
    return {p["id"]: p for p in scanner.ALL_PATTERNS}


def build_alias_map(tree):
    """Map each local name to the fully-qualified name it was imported as.

    import rsa                       -> {"rsa": "rsa"}
    import a.b.c                     -> {"a": "a"}
    import a.b as x                  -> {"x": "a.b"}
    from a.b import c as d           -> {"d": "a.b.c"}
    """
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    aliases[a.asname] = a.name
                else:
                    root = a.name.split(".")[0]
                    aliases[root] = root
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for a in node.names:
                if a.name != "*":
                    aliases[a.asname or a.name] = node.module + "." + a.name
    return aliases


def dotted_name(node):
    """'a.b.c' for a Name/Attribute chain, else None (calls, subscripts...)."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return list(reversed(parts))
    return None


def qualified_name(call, aliases):
    """Fully-qualified name of the function a Call node invokes, or None."""
    parts = dotted_name(call.func)
    if not parts:
        return None
    head = aliases.get(parts[0])
    if head is None:
        return ".".join(parts)          # not imported: use the name as written
    return ".".join([head] + parts[1:])


GENERIC_SIZE_KEYWORDS = ("bits", "key_size", "nbits", "key_bits", "modulus_bits", "size")
# Per-prime patterns: the call gives the size of ONE prime, modulus = 2 x.
PER_PRIME_IDS = {"RSA-MANUAL-PRIME", "RSA-MANUAL-PRIME-LIB"}


def size_argument(pid, call):
    """The argument node that carries the key size for this call, or None."""
    pos, names = SIZE_ARGS.get(pid, (0, GENERIC_SIZE_KEYWORDS))
    for kw in call.keywords:
        if kw.arg in names or (pid not in SIZE_ARGS and kw.arg in GENERIC_SIZE_KEYWORDS):
            return kw.value
    if len(call.args) > pos:
        return call.args[pos]
    return None


def resolve_key_size(pid, call, resolver):
    """(size, source) for a keygen call; (None, "unknown") if not resolvable."""
    arg = size_argument(pid, call)
    if arg is None:
        return None, "unknown"
    value, kind = resolver.resolve_expr(arg, call)
    if value is None or not MIN_BITS <= value <= MAX_BITS:
        return None, "unknown"
    return value, kind


def _name_basis(pid, call, kind):
    """size_basis text; 'resolved from <name>' keeps run_all.mark_defaults working."""
    arg = size_argument(pid, call)
    if kind == "literal":
        return "literal in call"
    if isinstance(arg, ast.Name):
        return "resolved from '" + arg.id + "'"
    return "inferred by constant propagation"


def detect_ast(rel_path, text):
    """Find crypto API calls through import aliases. None if text won't parse."""
    if not _API_ROOTS.search(text):
        return []                  # no crypto module is named anywhere: nothing to resolve
    try:
        tree = _parse_cached(text)
    except (SyntaxError, ValueError, RecursionError):
        return None
    aliases = build_alias_map(tree)
    resolver = Resolver(tree)
    patterns = _pattern_index()
    lines = text.splitlines()
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        pid = CALL_TABLE.get(qualified_name(node, aliases) or "")
        if pid is None or pid not in patterns:
            continue
        pat = patterns[pid]
        size, source = resolve_key_size(pid, node, resolver)
        modulus = size if (size and pat["primitive"] in ("RSA", "DSA", "DH")) else None
        line_no = node.lineno
        snippet = lines[line_no - 1].strip()[:200] if line_no <= len(lines) else ""
        findings.append({
            "file": rel_path,
            "line": line_no,
            "primitive": pat["primitive"],
            "pattern_id": pid,
            "description": pat["desc"],
            "confidence": pat["confidence"],
            "key_size": size,
            "modulus_bits": modulus,
            "size_basis": _name_basis(pid, node, source) if size else None,
            "key_size_source": source,
            "snippet": snippet,
            "detector": "ast",
        })
    return findings


def merge_ast_into_regex(regex_findings, ast_findings):
    """Regex findings stay untouched; AST adds only what regex missed.

    An AST finding is dropped when the regex detector already reported the
    same pattern id on the same line (AST uses the regex pattern ids), so
    nothing is counted twice and no old finding can disappear. Other regex
    hits on that line (e.g. the exponent 65537) must not hide the AST hit.
    """
    seen = {(f["line"], f["pattern_id"]) for f in regex_findings}
    extra = []
    for f in ast_findings or []:
        key = (f["line"], f["pattern_id"])
        if key not in seen:
            seen.add(key)
            extra.append(f)
    return regex_findings + extra


def _reclassify_source(f, calls_by_line, resolver):
    """Make key_size_source exact for a size the regex detector already found.

    The regex path only knows 'resolved from <name>'. If the syntax tree shows
    the value needed arithmetic (half = size // 2) the source is 'inferred'.
    The size itself is never changed, and the source is only updated when the
    tree gives the same number.
    """
    if not (f.get("size_basis") or "").startswith("resolved from"):
        return
    for call in calls_by_line.get(f["line"], []):
        value, kind = resolve_key_size(f["pattern_id"], call, resolver)
        if value == f["key_size"]:
            f["key_size_source"] = kind
            return


def refine_unknown_sizes(text, findings):
    """Fill in sizes the regex detector could not read (Day 4).

    Only findings that are key-generating and still have key_size None are
    touched; a size that is already known is never changed. The call on the
    finding's line is looked up in the syntax tree and its size argument is
    resolved by constant propagation. Returns how many findings were filled.
    """
    patterns = _pattern_index()
    if not any((patterns.get(f["pattern_id"]) or {}).get("keygen") for f in findings):
        return 0
    try:
        tree = _parse_cached(text)
    except (SyntaxError, ValueError, RecursionError):
        return 0
    resolver = Resolver(tree)
    calls_by_line = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            calls_by_line.setdefault(node.lineno, []).append(node)
    filled = 0
    for f in findings:
        pat = patterns.get(f["pattern_id"])
        if not pat or not pat.get("keygen"):
            continue
        if f.get("key_size") is not None:
            _reclassify_source(f, calls_by_line, resolver)
            continue
        for call in calls_by_line.get(f["line"], []):
            size, source = resolve_key_size(f["pattern_id"], call, resolver)
            if size is None:
                continue
            f["key_size"] = size
            f["key_size_source"] = source
            f["size_basis"] = _name_basis(f["pattern_id"], call, source)
            if f["primitive"] in ("RSA", "DSA", "DH"):
                if f["pattern_id"] in PER_PRIME_IDS:
                    f["modulus_bits"] = size * 2
                    f["size_basis"] += " (per-prime, modulus = 2 x)"
                else:
                    f["modulus_bits"] = size
            filled += 1
            break
    return filled
