"""
flags.py - edge-case flags on findings (Solo plan, Day 12).

A flag marks a weakness that is independent of quantum computers:

    NO_PADDING     textbook RSA, no padding
    PKCS1_V15      PKCS#1 v1.5 padding on encryption
    ECB            ECB block mode
    WEAK_HASH      MD2 / MD4 / MD5 / SHA-1
    INSECURE_RNG   Random, Math.random: not a cryptographic random source
    HARDCODED_KEY  key bytes written into the source
    HARDCODED_IV   IV / nonce written into the source
    SMALL_KEY      RSA/DSA/DH modulus under 2048 bits, EC curve under 224 bits

Java and JavaScript detectors set most flags from the API call itself. This
module adds what is common to every language (SMALL_KEY, WEAK_HASH, ECB from
the pattern) and the Python-only checks (hard-coded keys and IVs through the
syntax tree, textbook RSA through the existing padding heuristic).
"""
import ast

try:
    from astcache import parse as _parse_cached
except ImportError:
    from src.astcache import parse as _parse_cached
import re

try:
    from const_resolver import Resolver
except ImportError:
    from src.const_resolver import Resolver

FLAGS = ("NO_PADDING", "PKCS1_V15", "ECB", "WEAK_HASH", "INSECURE_RNG",
         "HARDCODED_KEY", "HARDCODED_IV", "SMALL_KEY")
PADDING_FLAGS = ("NO_PADDING", "PKCS1_V15")      # the only flags the CBOM calls padding risk

MIN_MODULUS_BITS = 2048          # RSA, DSA, DH
MIN_EC_BITS = 224


def add_flag(finding, name):
    """Add one flag (no duplicates, always sorted). Returns the finding."""
    flags = list(finding.get("flags") or [])
    if name not in flags:
        flags.append(name)
    finding["flags"] = sorted(flags)
    return finding


def size_flags(finding):
    """SMALL_KEY when a known key size is below the classical minimum."""
    prim = finding.get("primitive")
    if prim in ("RSA", "DSA", "DH"):
        bits = finding.get("modulus_bits") or finding.get("key_size")
        if bits and bits < MIN_MODULUS_BITS:
            add_flag(finding, "SMALL_KEY")
    elif prim == "ECC":
        bits = finding.get("key_size")
        if bits and bits < MIN_EC_BITS:
            add_flag(finding, "SMALL_KEY")
    return finding


_ECB_TEXT = re.compile(r"MODE_ECB|/ECB\b", re.I)


def pattern_flags(finding):
    """Flags that follow from the matched pattern / source line (regex findings)."""
    pid = finding.get("pattern_id", "")
    if pid == "HASH-WEAK":
        add_flag(finding, "WEAK_HASH")
    if finding.get("primitive") == "AES" and (pid == "AES-ECB" or _ECB_TEXT.search(finding.get("snippet", ""))):
        add_flag(finding, "ECB")
    return finding


def apply_basic_flags(findings):
    """Language-independent flags; safe to call more than once."""
    for f in findings:
        pattern_flags(f)
        size_flags(f)
        f["flags"] = sorted(f.get("flags") or [])
    return findings


# ---- Python: hard-coded key / IV ----------------------------------------------

_KEY_PATTERNS = {"AES-NEW", "AES-CRYPTOGRAPHY", "AES-FERNET"}
_DECODERS = {"fromhex", "b64decode", "unhexlify", "a2b_hex", "a2b_base64", "urlsafe_b64decode", "decode"}


def _literal(node):
    """True for a bytes/str constant (or a simple expression of constants)."""
    if isinstance(node, ast.Constant):
        return isinstance(node.value, (bytes, str)) and len(node.value) > 0
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mult, ast.Add)):
        return (_literal(node.left) or isinstance(node.left, ast.Constant)) and \
               (_literal(node.right) or isinstance(node.right, ast.Constant)) and \
               (_literal(node.left) or _literal(node.right))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
            and node.func.attr in _DECODERS and node.args:
        return _literal(node.args[0])
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
            and node.func.id in ("bytes", "bytearray") and node.args:
        return _literal(node.args[0])
    return False


def _literal_name(name, call, resolver):
    """True if `name` is bound to a literal in the enclosing function or the module."""
    for fn in resolver.enclosing_functions(call):
        a = fn.args
        params = {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs}
        values = [st for st in resolver._own_statements(fn) if st.lineno < call.lineno]
        bound = [resolver._assigned_value(st, name) for st in values]
        bound = [b for b in bound if b is not None]
        if bound:
            return _literal(bound[-1])
        if name in params:
            return False
    module = [resolver._assigned_value(st, name) for st in resolver._own_statements(resolver.tree)]
    module = [m for m in module if m is not None]
    return len(module) >= 1 and all(_literal(m) for m in module)


def _arg_is_literal(node, call, resolver):
    if node is None:
        return False
    if isinstance(node, ast.Name):
        return _literal_name(node.id, call, resolver)
    return _literal(node)


def _arg(call, index, *names):
    for kw in call.keywords:
        if kw.arg in names:
            return kw.value
    return call.args[index] if len(call.args) > index else None


def python_hardcoded_flags(text, findings):
    """HARDCODED_KEY / HARDCODED_IV on AES.new, AESGCM, Fernet calls."""
    if not any(f.get("pattern_id") in _KEY_PATTERNS for f in findings):
        return findings
    try:
        tree = _parse_cached(text)
    except (SyntaxError, ValueError, RecursionError):
        return findings
    resolver = Resolver(tree)
    calls = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            calls.setdefault(node.lineno, []).append(node)
    for f in findings:
        if f.get("pattern_id") not in _KEY_PATTERNS:
            continue
        for call in calls.get(f["line"], []):
            if _arg_is_literal(_arg(call, 0, "key"), call, resolver):
                add_flag(f, "HARDCODED_KEY")
            if f["pattern_id"] == "AES-NEW" and _arg_is_literal(_arg(call, 2, "iv", "nonce"), call, resolver):
                add_flag(f, "HARDCODED_IV")
    return findings


# ---- Python: textbook RSA -------------------------------------------------------

def python_padding_flags(text, findings):
    """NO_PADDING on raw modular exponentiation (the existing padding heuristic)."""
    try:
        from edge_cases import padding_flag_in_text
    except ImportError:
        from src.edge_cases import padding_flag_in_text
    for f in findings:
        if f.get("pattern_id") in ("RSA-MODEXP", "RSA-MANUAL-MODPOW-OP") and padding_flag_in_text(text, f["line"]):
            add_flag(f, "NO_PADDING")
    return findings


def apply_python_flags(text, findings):
    python_padding_flags(text, findings)
    python_hardcoded_flags(text, findings)
    return apply_basic_flags(findings)
