"""
js_detector.py - JavaScript / TypeScript crypto detector v1 (Solo plan, Day 9).

Covers the Node.js `crypto` module, WebCrypto, jsonwebtoken and node-forge:

    crypto.generateKeyPair[Sync]('rsa' | 'ec' | 'dsa' | 'dh' | 'ed25519' ...)
    crypto.createDiffieHellman(2048) / getDiffieHellman('modp14') / createECDH('prime256v1')
    crypto.createSign('RSA-SHA256') / createVerify(...)
    crypto.publicEncrypt / privateDecrypt (padding option)  privateEncrypt / publicDecrypt
    crypto.createCipheriv('aes-128-ecb', ...) / createDecipheriv
    crypto.createHash('md5' | 'sha1' | 'sha256' ...)
    crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048 ... })
    jwt.sign(p, k, { algorithm: 'RS256' })   algorithms: ['RS256', 'ES256']
    forge.pki.rsa.generateKeyPair(2048) / forge.md.sha1.create() / forge.cipher.createCipher('AES-ECB')
    Math.random()                                   (insecure RNG, low confidence)

Comments, string literals and regex literals are masked first, so text such as
"we never call createHash('md5')" is not reported. Key sizes come from literals,
named curves and file-level const declarations (see resolve_name). TypeScript
files use the same detector.

detect_js(rel_path, text) -> list of finding dicts (the scanner contract).
"""
import re

try:
    from java_detector import (MAX_BITS, MIN_BITS, _apply_size, _balanced, _brace_blocks,
                               _enclosing, _finding, _first_arg, _inside, curve_bits, eval_int,
                               split_args)
    from flags import add_flag, apply_basic_flags
except ImportError:
    from src.java_detector import (MAX_BITS, MIN_BITS, _apply_size, _balanced, _brace_blocks,
                                   _enclosing, _finding, _first_arg, _inside, curve_bits,
                                   eval_int, split_args)
    from src.flags import add_flag, apply_basic_flags

# ---- masking ---------------------------------------------------------------

_REGEX_PREV = set("(,=:[!&|?{};") | {""}


def mask_js(text):
    """Blank out comments and regex literals; list string/template spans.

    Returns (code, spans) like the Java masker: offsets and newlines are kept,
    comments become spaces, `spans` holds (start, end) of each string literal.
    """
    out = list(text)
    spans = []
    i, n = 0, len(text)
    prev = ""                                   # last significant character
    while i < n:
        c = text[i]
        two = text[i:i + 2]
        if two == "//":
            j = text.find("\n", i)
            j = n if j == -1 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        elif two == "/*":
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
        elif c in "\"'`":
            j = i + 1
            while j < n and text[j] != c and (c == "`" or text[j] != "\n"):
                j += 2 if text[j] == "\\" else 1
            j = min(j + 1, n)
            spans.append((i, j))
            prev = c
            i = j
        elif c == "/" and prev in _REGEX_PREV:          # regex literal
            j, in_class = i + 1, False
            while j < n and text[j] != "\n":
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == "[":
                    in_class = True
                elif text[j] == "]":
                    in_class = False
                elif text[j] == "/" and not in_class:
                    break
                j += 1
            if j < n and text[j] == "/":
                for k in range(i, j + 1):
                    out[k] = " "
                prev = ")"
                i = j + 1
            else:
                prev = c
                i += 1
        else:
            if not c.isspace():
                prev = c
            i += 1
    return "".join(out), spans


# ---- tables ----------------------------------------------------------------

KEYPAIR_TYPES = {"rsa": "RSA", "rsa-pss": "RSA", "dsa": "DSA", "ec": "ECC", "dh": "DH",
                 "ed25519": "ECC", "ed448": "ECC", "x25519": "ECC", "x448": "ECC"}
MODP_BITS = {"modp1": 768, "modp2": 1024, "modp5": 1536, "modp14": 2048,
             "modp15": 3072, "modp16": 4096, "modp17": 6144, "modp18": 8192}
WEAK_HASHES = {"md4", "md5", "sha1", "sha-1"}
HASHES = WEAK_HASHES | {"sha224", "sha256", "sha384", "sha512", "sha-224", "sha-256",
                        "sha-384", "sha-512", "sha3-224", "sha3-256", "sha3-384", "sha3-512",
                        "sha512-256", "sha512-224"}
WEBCRYPTO_RSA = {"RSASSA-PKCS1-V1_5", "RSA-PSS", "RSA-OAEP"}
WEBCRYPTO_EC = {"ECDSA", "ECDH", "ED25519", "X25519"}
WEBCRYPTO_AES = {"AES-GCM", "AES-CBC", "AES-CTR", "AES-KW"}

_Q = r"""['"]([^'"\n]+)['"]"""
RX_KEYPAIR = re.compile(r"\bgenerateKeyPair(?:Sync)?\s*\(\s*" + _Q)
RX_DH = re.compile(r"\bcreateDiffieHellman\s*\(")
RX_DH_GROUP = re.compile(r"\b(?:getDiffieHellman|createDiffieHellmanGroup)\s*\(\s*" + _Q)
RX_ECDH = re.compile(r"\bcreateECDH\s*\(\s*" + _Q)
RX_SIGN = re.compile(r"\bcreate(Sign|Verify)\s*\(\s*" + _Q)
RX_RSA_CRYPT = re.compile(r"\b(publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt)\s*\(")
RX_CIPHER = re.compile(r"\bcreate(Cipheriv|Decipheriv|Cipher|Decipher)\s*\(\s*" + _Q)
RX_HASH = re.compile(r"\bcreateHash\s*\(\s*" + _Q)
RX_SUBTLE = re.compile(r"\bsubtle\s*\.\s*generateKey\s*\(")
RX_JWT = re.compile(r"""\balg(?:orithms?)?\s*:\s*(\[[^\]]*\]|['"][^'"\n]*['"])""")
RX_JWT_TOKEN = re.compile(r"""['"]((?:RS|PS|ES)(?:256|384|512)K?|EdDSA)['"]""")
RX_FORGE_RSA = re.compile(r"\bforge\s*\.\s*pki\s*\.\s*rsa\s*\.\s*generateKeyPair(?:Async)?\s*\(")
RX_FORGE_MD = re.compile(r"\bforge\s*\.\s*md\s*\.\s*(md5|sha1|sha256|sha384|sha512)\s*\.\s*create\s*\(")
RX_FORGE_CIPHER = re.compile(r"\bforge\s*\.\s*cipher\s*\.\s*create(?:De)?[Cc]ipher\s*\(\s*" + _Q)
RX_MATH_RANDOM = re.compile(r"\bMath\s*\.\s*random\s*\(\s*\)")


# ---- file-level constants --------------------------------------------------

_DECL = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*number\s*)?=\s*([^;,\n]+)")


class _Names:
    """Resolves `const NAME = <int expr>` within one file."""

    def __init__(self, code, spans=()):
        self.code = code
        self.blocks = _brace_blocks(code, list(spans))
        self.decl = {}
        for m in _DECL.finditer(code):
            self.decl.setdefault(m.group(1), []).append(m.group(2).strip())

    def _is_parameter(self, name, pos=None):
        """True if `name` is a parameter of a function that contains offset pos.

        Without a position the whole file is searched (the cautious answer).
        """
        n = re.escape(name)
        if pos is None:
            return bool(re.search(r"\bfunction\s*[\w$]*\s*\([^)]*\b" + n + r"\b", self.code)
                        or re.search(r"\([^)()]*\b" + n + r"\b[^)()]*\)\s*(?::\s*[\w<>\[\]]+\s*)?=>", self.code)
                        or re.search(r"\b" + n + r"\s*=>", self.code))
        for start, _end in _enclosing(self.blocks, pos):
            head_start = max(self.code.rfind(c, 0, start) for c in ";{}") + 1
            header = self.code[head_start:start]
            if re.search(r"\([^()]*\b" + n + r"\b[^()]*\)", header) or re.search(r"\b" + n + r"\s*=>", header):
                return True
        return False

    def lookup(self, name, depth=0, pos=None):
        if depth > 6 or "." in name:
            return None, "unknown"
        exprs = self.decl.get(name)
        if not exprs or self._is_parameter(name, pos):
            return None, "unknown"
        look = lambda n: self.lookup(n, depth + 1, pos)
        results = {eval_int(e, look, depth + 1)[0] for e in exprs}
        if len(results) != 1 or None in results:
            return None, "unknown"
        value = results.pop()
        kind = eval_int(exprs[0], look, depth + 1)[1]
        return value, ("resolved_constant" if kind in ("literal", "resolved_constant") else "inferred")


_JS_LITERAL = re.compile(
    r"""^(?:'[^'\n]*'|"[^"\n]*"|`[^`$]*`"""
    r"""|Buffer\s*\.\s*from\s*\(\s*(?:'[^'\n]*'|"[^"\n]*"|`[^`$]*`|\[[^\]]*\])[^)]*\)"""
    r"""|Buffer\s*\.\s*alloc\s*\(\s*\d+[^)]*\)"""
    r"""|new\s+Uint8Array\s*\(\s*(?:\[[^\]]*\]|\d+)\s*\))$""")


def is_js_literal(expr, names, pos=None, _depth=0):
    """True if a key / IV argument is written into the source (directly or via a const)."""
    expr = expr.strip()
    if _JS_LITERAL.match(expr):
        return True
    if _depth == 0 and re.fullmatch(r"[A-Za-z_$][\w$]*", expr):
        decls = names.decl.get(expr)
        return bool(decls) and not names._is_parameter(expr, pos) and all(
            is_js_literal(d, names, pos, 1) for d in decls)
    return False


def _size_of(expr, names, pos=None):
    """(bits, source, basis) for an int expression, or (None, 'unknown', None)."""
    expr = expr.strip()
    value, kind = eval_int(expr, lambda n: names.lookup(n, 0, pos))
    if value is None or not MIN_BITS <= value <= MAX_BITS:
        return None, "unknown", None
    if kind == "literal":
        return value, kind, "literal in call"
    if re.fullmatch(r"[A-Za-z_$][\w$]*", expr):
        return value, kind, "resolved from '" + expr + "'"
    return value, kind, "inferred by constant propagation"


def _option(args, key):
    """Raw text of `key: <value>` inside an options object, or None."""
    m = re.search(r"\b" + key + r"\s*:\s*([^,}\n]+)", args)
    return m.group(1).strip() if m else None


def _string_option(args, key):
    m = re.search(r"\b" + key + r"""\s*:\s*['"]([^'"\n]+)['"]""", args)
    return m.group(1) if m else None


def _curve_size(finding, curve):
    bits = curve_bits(curve) if curve else None
    if bits:
        _apply_size(finding, bits, "inferred", "named curve " + curve)


# ---- detector --------------------------------------------------------------

def detect_js(rel_path, text):
    """Find crypto API calls in one JavaScript / TypeScript source file."""
    code, spans = mask_js(text)
    lines = text.splitlines()
    starts = [0] + [m.end() for m in re.finditer("\n", code)]
    names = _Names(code, spans)

    def line_of(pos):
        lo, hi = 0, len(starts)
        while lo < hi:
            mid = (lo + hi) // 2
            if starts[mid] <= pos:
                lo = mid + 1
            else:
                hi = mid
        return lo

    def each(rx):
        for m in rx.finditer(code):
            if not _inside(spans, m.start()):
                yield m, line_of(m.start())

    def call_args(m):
        """Argument text of the call whose '(' ends this match (or starts after it)."""
        open_idx = code.find("(", m.start())
        args, _ = _balanced(code, open_idx)
        return args or ""

    found = []

    for m, ln in each(RX_KEYPAIR):
        kind = m.group(1).lower()
        prim = KEYPAIR_TYPES.get(kind)
        if not prim:
            continue
        f = _finding(rel_path, lines, ln, prim, "JS-KEYPAIR-" + kind.upper(),
                     "generateKeyPair('%s')" % m.group(1), "keygen")
        opts = call_args(m)
        if prim in ("RSA", "DSA", "DH"):
            raw = _option(opts, "modulusLength")
            if raw:
                bits, source, basis = _size_of(raw, names, m.start())
                if bits:
                    _apply_size(f, bits, source, basis)
        elif prim == "ECC":
            _curve_size(f, _string_option(opts, "namedCurve"))
        found.append(f)

    for m, ln in each(RX_DH):
        f = _finding(rel_path, lines, ln, "DH", "JS-DH-CREATE",
                     "createDiffieHellman", "key-agreement")
        first = _first_arg(call_args(m))
        bits, source, basis = _size_of(first, names, m.start()) if first else (None, "unknown", None)
        if bits:
            _apply_size(f, bits, source, basis)
        found.append(f)

    for m, ln in each(RX_DH_GROUP):
        f = _finding(rel_path, lines, ln, "DH", "JS-DH-GROUP", "DH group " + m.group(1),
                     "key-agreement")
        if m.group(1).lower() in MODP_BITS:
            _apply_size(f, MODP_BITS[m.group(1).lower()], "inferred", "group " + m.group(1))
        found.append(f)

    for m, ln in each(RX_ECDH):
        f = _finding(rel_path, lines, ln, "ECC", "JS-ECDH", "createECDH " + m.group(1),
                     "key-agreement")
        _curve_size(f, m.group(1))
        found.append(f)

    for m, ln in each(RX_SIGN):
        verb = m.group(1).lower()                      # sign / verify
        alg = m.group(2).upper()
        if "RSA" in alg:
            prim = "RSA"
        elif "ECDSA" in alg:
            prim = "ECC"
        elif "DSA" in alg:
            prim = "DSA"
        else:
            continue                                    # 'SHA256' alone: key type unknown
        found.append(_finding(rel_path, lines, ln, prim, "JS-%s-%s" % (verb.upper(), prim),
                              "create%s %s" % (verb.capitalize(), m.group(2)), verb))

    for m, ln in each(RX_RSA_CRYPT):
        fn = m.group(1)
        args = call_args(m)
        pad = re.search(r"\b(RSA_(?:NO_PADDING|PKCS1_PADDING|PKCS1_OAEP_PADDING|PKCS1_PSS_PADDING))\b", args)
        flags = []
        if pad:
            if pad.group(1) == "RSA_NO_PADDING":
                flags.append("NO_PADDING")
            elif pad.group(1) == "RSA_PKCS1_PADDING":
                flags.append("PKCS1_V15")
        elif fn in ("privateEncrypt", "publicDecrypt"):
            flags.append("PKCS1_V15")                   # Node's default for these two
        purpose = "encrypt" if fn in ("publicEncrypt", "privateEncrypt") else "decrypt"
        found.append(_finding(rel_path, lines, ln, "RSA", "JS-RSA-" + fn.upper(),
                              "RSA " + fn, purpose, flags))

    for m, ln in each(RX_CIPHER):
        alg = m.group(2).lower()
        am = re.fullmatch(r"aes[-_]?(128|192|256)(?:[-_]([a-z0-9]+))?", alg)
        if not am:
            continue
        mode = am.group(2)
        flags = ["ECB"] if mode == "ecb" else []
        purpose = "encrypt" if m.group(1) in ("Cipheriv", "Cipher") else "decrypt"
        f = _finding(rel_path, lines, ln, "AES", "JS-CIPHER-AES", "AES cipher " + m.group(2),
                     purpose, flags)
        _apply_size(f, int(am.group(1)), "literal", "literal in algorithm name")
        if m.group(1) in ("Cipheriv", "Decipheriv"):
            args = split_args(call_args(m))
            if len(args) > 1 and is_js_literal(args[1], names, m.start()):
                add_flag(f, "HARDCODED_KEY")
            if len(args) > 2 and is_js_literal(args[2], names, m.start()):
                add_flag(f, "HARDCODED_IV")
        found.append(f)

    for m, ln in each(RX_HASH):
        alg = m.group(1).lower()
        if alg in HASHES:
            found.append(_finding(rel_path, lines, ln, "SHA", "JS-HASH-" + alg.upper(),
                                  "createHash " + m.group(1), "hash",
                                  ["WEAK_HASH"] if alg in WEAK_HASHES else []))

    for m, ln in each(RX_SUBTLE):
        algo = _first_arg(call_args(m))
        name = (_string_option(algo, "name") or "").upper()
        if name in WEBCRYPTO_RSA:
            f = _finding(rel_path, lines, ln, "RSA", "JS-WEBCRYPTO-RSA", "WebCrypto " + name, "keygen")
            raw = _option(algo, "modulusLength")
            if raw:
                bits, source, basis = _size_of(raw, names, m.start())
                if bits:
                    _apply_size(f, bits, source, basis)
            found.append(f)
        elif name in WEBCRYPTO_EC:
            f = _finding(rel_path, lines, ln, "ECC", "JS-WEBCRYPTO-EC", "WebCrypto " + name,
                         "key-agreement" if name in ("ECDH", "X25519") else "keygen")
            _curve_size(f, _string_option(algo, "namedCurve"))
            found.append(f)
        elif name in WEBCRYPTO_AES:
            f = _finding(rel_path, lines, ln, "AES", "JS-WEBCRYPTO-AES", "WebCrypto " + name, "keygen")
            raw = _option(algo, "length")
            if raw:
                bits, source, basis = _size_of(raw, names, m.start())
                if bits:
                    _apply_size(f, bits, source, basis)
            found.append(f)

    for m, ln in each(RX_JWT):
        for tok in RX_JWT_TOKEN.finditer(m.group(1)):
            alg = tok.group(1)
            prim = "ECC" if alg.startswith("ES") or alg == "EdDSA" else "RSA"
            found.append(_finding(rel_path, lines, ln, prim, "JS-JWT-" + alg.upper(),
                                  "JWT algorithm " + alg, "sign"))

    for m, ln in each(RX_FORGE_RSA):
        f = _finding(rel_path, lines, ln, "RSA", "JS-FORGE-RSA", "forge RSA keypair", "keygen")
        first = _first_arg(call_args(m))
        raw = first if not first.startswith("{") else _option(first, "bits")
        if raw:
            bits, source, basis = _size_of(raw, names, m.start())
            if bits:
                _apply_size(f, bits, source, basis)
        found.append(f)

    for m, ln in each(RX_FORGE_MD):
        alg = m.group(1)
        found.append(_finding(rel_path, lines, ln, "SHA", "JS-FORGE-" + alg.upper(),
                              "forge md." + alg, "hash",
                              ["WEAK_HASH"] if alg in ("md5", "sha1") else []))

    for m, ln in each(RX_FORGE_CIPHER):
        am = re.fullmatch(r"AES[-_]([A-Z0-9]+)", m.group(1).upper())
        if am:
            found.append(_finding(rel_path, lines, ln, "AES", "JS-FORGE-AES", "forge " + m.group(1),
                                  "encrypt", ["ECB"] if am.group(1) == "ECB" else []))

    for m, ln in each(RX_MATH_RANDOM):
        found.append(_finding(rel_path, lines, ln, "RNG", "JS-RNG-MATH-RANDOM",
                              "Math.random() (not cryptographically secure)", "random",
                              ["INSECURE_RNG"], confidence="low"))

    apply_basic_flags(found)
    found.sort(key=lambda f: (f["line"], f["pattern_id"]))
    return found
