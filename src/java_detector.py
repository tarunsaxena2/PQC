"""
java_detector.py - Java crypto detector v1 (Solo plan, Day 7).

Finds the JCA calls that choose a cryptographic algorithm:

    KeyPairGenerator.getInstance("RSA" | "EC" | "DSA" | "DH" | ...)
    Cipher.getInstance("RSA/ECB/NoPadding")      transformation is parsed
    Signature.getInstance("SHA256withRSA" | "SHA256withECDSA" | ...)
    KeyAgreement.getInstance("ECDH" | "DH" | ...)
    MessageDigest.getInstance("MD5" | "SHA-1" | "SHA-256" | ...)
    KeyGenerator.getInstance("AES")  /  new SecretKeySpec(k, "AES")
    new Random() / Math.random() / ThreadLocalRandom     (insecure RNG)

Comments and string literals are masked first, so text such as
"we do not use Cipher.getInstance here" is never reported. Key sizes that sit
on a later line (g.initialize(2048)) are resolved here too (Day 8): literals,
named curves, int constants, simple arithmetic and static final constants from
other files of the same scan (see build_index / use_index).

detect_java(rel_path, text) -> list of finding dicts (the scanner contract).
"""
import contextvars
import os
import re

try:
    from flags import add_flag, apply_basic_flags
except ImportError:
    from src.flags import add_flag, apply_basic_flags

# ---- masking ---------------------------------------------------------------

def mask_comments_and_find_strings(text):
    """Blank out comments (keeping offsets and newlines) and list string spans.

    Returns (code, spans): `code` is `text` with every comment replaced by
    spaces; `spans` is a list of (start, end) offsets of string/char literals
    (the quotes included), taken from `code`.
    """
    out = list(text)
    spans = []
    i, n = 0, len(text)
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
        elif text[i:i + 3] == '"""':                      # text block
            j = text.find('"""', i + 3)
            j = n if j == -1 else j + 3
            spans.append((i, j))
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            j = min(j + 1, n)
            spans.append((i, j))
            i = j
        else:
            i += 1
    return "".join(out), spans


def _inside(spans, pos):
    """True if offset pos lies inside any string span."""
    lo, hi = 0, len(spans)
    while lo < hi:
        mid = (lo + hi) // 2
        s, e = spans[mid]
        if pos < s:
            hi = mid
        elif pos >= e:
            lo = mid + 1
        else:
            return True
    return False


# ---- tables ----------------------------------------------------------------

KPG_ALGOS = {
    "RSA": "RSA", "EC": "ECC", "ECDSA": "ECC", "DSA": "DSA",
    "DH": "DH", "DIFFIEHELLMAN": "DH",
    "ED25519": "ECC", "ED448": "ECC", "EDDSA": "ECC",
    "X25519": "ECC", "X448": "ECC", "XDH": "ECC",
}
KA_ALGOS = {"ECDH": "ECC", "DH": "DH", "DIFFIEHELLMAN": "DH",
            "X25519": "ECC", "X448": "ECC", "XDH": "ECC"}
WEAK_DIGESTS = {"MD2", "MD5", "SHA", "SHA1", "SHA-1"}
DIGESTS = WEAK_DIGESTS | {"SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA-512/256",
                          "SHA-512/224", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"}

_STR = r'"([^"\n]*)"'
RX_KPG = re.compile(r'\bKeyPairGenerator\s*\.\s*getInstance\s*\(\s*' + _STR)
RX_CIPHER = re.compile(r'\bCipher\s*\.\s*getInstance\s*\(\s*' + _STR)
RX_SIG = re.compile(r'\bSignature\s*\.\s*getInstance\s*\(\s*' + _STR)
RX_KA = re.compile(r'\bKeyAgreement\s*\.\s*getInstance\s*\(\s*' + _STR)
RX_MD = re.compile(r'\bMessageDigest\s*\.\s*getInstance\s*\(\s*' + _STR)
RX_KEYGEN = re.compile(r'\bKeyGenerator\s*\.\s*getInstance\s*\(\s*' + _STR)
RX_SKS = re.compile(r'\bnew\s+SecretKeySpec\s*\(')
RX_IV = re.compile(r'\bnew\s+IvParameterSpec\s*\(')
RX_GCM = re.compile(r'\bnew\s+GCMParameterSpec\s*\(')
RX_RANDOM = re.compile(r'\bnew\s+(?:java\s*\.\s*util\s*\.\s*)?Random\s*\(')
RX_MATH_RANDOM = re.compile(r'\bMath\s*\.\s*random\s*\(\s*\)')
RX_TLR = re.compile(r'\bThreadLocalRandom\s*\.\s*current\s*\(')


# ---- helpers ---------------------------------------------------------------

def _finding(rel_path, lines, line_no, primitive, pattern_id, desc, purpose,
             flags=(), confidence="high"):
    snippet = lines[line_no - 1].strip()[:200] if line_no <= len(lines) else ""
    return {
        "file": rel_path, "line": line_no, "primitive": primitive,
        "pattern_id": pattern_id, "description": desc, "confidence": confidence,
        "key_size": None, "modulus_bits": None, "size_basis": None,
        "key_size_source": "unknown", "snippet": snippet, "usage_purpose": purpose, "flags": list(flags),
        "detector": "java",
    }


def parse_transformation(value):
    """Split 'RSA/ECB/PKCS1Padding' into (algorithm, mode, padding), upper-cased."""
    parts = [p.strip() for p in value.split("/")]
    alg = parts[0].upper() if parts else ""
    mode = parts[1].upper() if len(parts) > 1 else None
    pad = parts[2].upper() if len(parts) > 2 else None
    return alg, mode, pad


def cipher_flags(alg, mode, pad):
    """Edge-case flags that follow from a Cipher transformation."""
    flags = []
    if alg == "RSA":
        if pad == "NOPADDING":
            flags.append("NO_PADDING")
        if pad == "PKCS1PADDING":
            flags.append("PKCS1_V15")
    elif alg.startswith("AES"):
        if mode == "ECB" or mode is None:      # plain "AES" means AES/ECB in Java
            flags.append("ECB")
    return flags


# ---- key size resolution (Day 8) ---------------------------------------------

MIN_BITS, MAX_BITS = 56, 16384
_CURVE_RX = (re.compile(r"^(?:secp|sect|prime|c2tnb)(\d{3})"), re.compile(r"^P-?(\d{3})$", re.I),
             re.compile(r"^brainpoolP(\d{3})", re.I), re.compile(r"^(?:nist)?[PBK]-?(\d{3})$", re.I))
_CURVE_FIXED = {"X25519": 255, "ED25519": 255, "X448": 448, "ED448": 448}


def curve_bits(name):
    """Field size in bits for a named curve ('secp256r1', 'P-384', ...), else None."""
    key = name.strip()
    if key.upper() in _CURVE_FIXED:
        return _CURVE_FIXED[key.upper()]
    for rx in _CURVE_RX:
        m = rx.match(key)
        if m:
            return int(m.group(1))
    return None


class JavaIndex:
    """static final int constants of every Java file in the current scan."""

    def __init__(self):
        self.qualified = {}      # "Config.KEY_BITS" -> int
        self.simple = {}         # "KEY_BITS" -> int, or None when two files disagree


_CTX = contextvars.ContextVar("java_index", default=None)

_FIELD_RX = re.compile(
    r'\b(?:public\s+|private\s+|protected\s+|static\s+|final\s+)*'
    r'(?:int|long|Integer|Long|short)\s+([A-Za-z_]\w*)\s*=\s*([^;{}]+);')
_CLASS_RX = re.compile(r'\b(?:class|interface|enum)\s+([A-Za-z_]\w*)')


def _file_constants(code):
    """{NAME: expr} for static final int declarations in one (comment-free) file."""
    out = {}
    for m in _FIELD_RX.finditer(code):
        head = code[m.start():m.start() + m.group(0).find(m.group(1))]
        if "static" in head and "final" in head:
            out[m.group(1)] = m.group(2).strip()
    return out


def build_index(paths):
    """Collect static final int constants from the given Java files."""
    idx = JavaIndex()
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            continue
        code, _ = mask_comments_and_find_strings(text)
        consts = _file_constants(code)
        if not consts:
            continue
        cm = _CLASS_RX.search(code)
        owner = cm.group(1) if cm else os.path.splitext(os.path.basename(path))[0]

        def look(name, _c=consts):
            if name in _c:
                return eval_int(_c[name], look_local(_c), 0)
            return None, "unknown"

        for name in consts:
            value, _kind = look(name)
            if value is None:
                continue
            idx.qualified[owner + "." + name] = value
            if name in idx.simple and idx.simple[name] != value:
                idx.simple[name] = None
            else:
                idx.simple.setdefault(name, value)
    return idx


def use_index(index):
    """Make `index` visible to detect_java in this thread; returns a reset token."""
    return _CTX.set(index)


def reset_index(token):
    _CTX.reset(token)


def look_local(consts):
    """Lookup function over a plain {NAME: expr} dict (used while indexing)."""
    def look(name, depth=0):
        if name in consts and depth < 6:
            return eval_int(consts[name], look_local(consts), depth + 1)
        return None, "unknown"
    return look


_TOK = re.compile(r"\s*(?:(0[xX][0-9a-fA-F]+|\d[\d_]*)[lL]?|([A-Za-z_$][\w.$]*)|(<<|>>|\*\*|[-+*/()]))")


def eval_int(expr, lookup, depth=0):
    """Evaluate a Java int expression. Returns (value, kind) or (None, 'unknown').

    kind is 'literal' (a plain number), 'resolved_constant' (a name for one
    number) or 'inferred' (arithmetic or several hops).
    """
    if depth > 6:
        return None, "unknown"
    toks, pos = [], 0
    expr = expr.strip()
    while pos < len(expr):
        m = _TOK.match(expr, pos)
        if not m:
            return None, "unknown"
        toks.append(m.group(1) or m.group(2) or m.group(3))
        pos = m.end()
    if not toks:
        return None, "unknown"
    state = {"i": 0, "inferred": False, "named": False}

    def peek():
        return toks[state["i"]] if state["i"] < len(toks) else None

    def take():
        t = peek()
        state["i"] += 1
        return t

    def primary():
        t = take()
        if t is None:
            raise ValueError
        if t == "(":
            v = shift()
            if take() != ")":
                raise ValueError
            state["inferred"] = True
            return v
        if t == "-":
            state["inferred"] = True
            return -primary()
        if t[0].isdigit():
            return int(t.replace("_", ""), 0) if t[:2].lower() == "0x" else int(t.replace("_", ""))
        if re.match(r"[A-Za-z_$]", t):
            v, kind = lookup(t)
            if v is None:
                raise ValueError
            state["named"] = True
            if kind == "inferred":
                state["inferred"] = True
            return v
        raise ValueError

    def power():
        v = primary()
        if peek() == "**":                          # JavaScript: right-associative
            take()
            e = power()
            state["inferred"] = True
            if not 0 <= e <= 32:
                raise ValueError
            v = v ** e
        return v

    def mul():
        v = power()
        while peek() in ("*", "/"):
            op = take()
            r = power()
            state["inferred"] = True
            if op == "*":
                v *= r
            else:
                if r == 0:
                    raise ValueError
                v //= r
        return v

    def add():
        v = mul()
        while peek() in ("+", "-"):
            op = take()
            r = mul()
            state["inferred"] = True
            v = v + r if op == "+" else v - r
        return v

    def shift():
        v = add()
        while peek() in ("<<", ">>"):
            op = take()
            r = add()
            state["inferred"] = True
            if not 0 <= r <= 32:
                raise ValueError
            v = v << r if op == "<<" else v >> r
        return v

    try:
        value = shift()
        if state["i"] != len(toks) or abs(value) > (1 << 20):
            return None, "unknown"
    except (ValueError, RecursionError):
        return None, "unknown"
    if state["inferred"]:
        return value, "inferred"
    return value, ("resolved_constant" if state["named"] else "literal")


def _brace_blocks(code, spans):
    """[(open, close)] of every {...} block, ignoring braces inside strings."""
    blocks, stack, si = [], [], 0
    for i, ch in enumerate(code):
        while si < len(spans) and spans[si][1] <= i:
            si += 1
        if si < len(spans) and spans[si][0] <= i < spans[si][1]:
            continue
        if ch == "{":
            stack.append(i)
        elif ch == "}" and stack:
            blocks.append((stack.pop(), i))
    return blocks


def _enclosing(blocks, pos):
    """Blocks that contain pos, innermost first."""
    inside = [b for b in blocks if b[0] < pos < b[1]]
    return sorted(inside, key=lambda b: b[1] - b[0])


def _balanced(code, open_idx):
    """(inner text, index of closing paren) for the '(' at open_idx, or (None, -1)."""
    depth = 0
    for i in range(open_idx, len(code)):
        if code[i] == "(":
            depth += 1
        elif code[i] == ")":
            depth -= 1
            if depth == 0:
                return code[open_idx + 1:i], i
    return None, -1


def _first_arg(args):
    """First top-level comma-separated argument of an argument list."""
    depth = 0
    for i, ch in enumerate(args):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            return args[:i].strip()
    return args.strip()


def split_args(args):
    """All top-level comma-separated arguments of an argument list."""
    out, depth, cur = [], 0, []
    for ch in args:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail or out:
        out.append(tail)
    return out


# Bytes that are written into the source: "text".getBytes(), new byte[]{...},
# new byte[16] (all zeros), or a decode of a string literal.
_JAVA_LITERAL_BYTES = re.compile(
    r'^(?:"[^"\n]*"\s*\.\s*getBytes\s*\([^)]*\)'
    r'|new\s+byte\s*\[\s*\]\s*\{.*\}'
    r'|new\s+byte\s*\[\s*\d+\s*\]'
    r'|(?:(?:java\s*\.\s*util\s*\.\s*)?Base64\s*\.\s*getDecoder\s*\(\s*\)\s*\.\s*decode|DatatypeConverter\s*\.\s*parseHexBinary'
    r'|Hex\s*\.\s*decodeHex|Hex\s*\.\s*decode)\s*\(\s*"[^"\n]*"\s*\))$', re.S)


def is_java_literal_bytes(arg):
    """True if a key/IV argument is bytes written into the source."""
    return bool(_JAVA_LITERAL_BYTES.match(arg.strip()))


class _Resolver:
    """Resolves int names for one Java file."""

    def __init__(self, code, spans):
        self.code = code
        self.blocks = _brace_blocks(code, spans)
        self.decl = {}                      # name -> [(pos, expr)]
        for m in _FIELD_RX.finditer(code):
            self.decl.setdefault(m.group(1), []).append((m.start(), m.group(2).strip()))

    def _is_parameter(self, name, pos):
        """True if `name` is a method parameter of a method enclosing pos."""
        for start, _end in _enclosing(self.blocks, pos):
            head_start = max(self.code.rfind(c, 0, start) for c in ";{}") + 1
            header = self.code[head_start:start]
            if re.search(r'\(\s*[^()]*\b(?:int|long|Integer|Long|short)\s+' + re.escape(name)
                         + r'\s*[,)]', header):
                return True
        return False

    def lookup(self, name, pos, depth=0):
        if depth > 6:
            return None, "unknown"
        if "." in name:                                     # Config.KEY_BITS
            idx = _CTX.get()
            if idx and name in idx.qualified:
                return idx.qualified[name], "resolved_constant"
            return None, "unknown"
        decls = self.decl.get(name, [])
        enclosing = _enclosing(self.blocks, pos)
        local = [d for d in decls if d[0] < pos
                 and any(b[0] < d[0] < b[1] for b in enclosing[:-1] or enclosing)]
        if local:
            expr = max(local)[1]
            return eval_int(expr, lambda n, p=pos: self.lookup(n, p, depth + 1), depth + 1)
        if self._is_parameter(name, pos):
            return None, "unknown"
        if decls:
            values = {eval_int(e, lambda n, p=pos: self.lookup(n, p, depth + 1), depth + 1)[0]
                      for _, e in decls}
            if len(values) == 1 and None not in values:
                return values.pop(), "resolved_constant"
            return None, "unknown"
        idx = _CTX.get()
        if idx and idx.simple.get(name) is not None:
            return idx.simple[name], "resolved_constant"
        return None, "unknown"


def _size_from_argument(arg, resolver, pos):
    """(bits, source, basis) for the first argument of initialize()/init()."""
    arg = arg.strip()
    m = re.match(r'new\s+ECGenParameterSpec\s*\(\s*"([^"]+)"\s*\)', arg)
    if m:
        bits = curve_bits(m.group(1))
        if bits:
            return bits, "inferred", "named curve " + m.group(1)
        return None, "unknown", None
    m = re.match(r'new\s+RSAKeyGenParameterSpec\s*\(', arg)
    if m:
        inner, _ = _balanced(arg, m.end() - 1)
        arg = _first_arg(inner or "")
    if arg.startswith("new "):
        return None, "unknown", None
    value, kind = eval_int(arg, lambda n: resolver.lookup(n, pos))
    if value is None or not MIN_BITS <= value <= MAX_BITS:
        return None, "unknown", None
    if kind == "literal":
        basis = "literal in call"
    elif re.fullmatch(r"[A-Za-z_][\w.]*", arg):
        basis = "resolved from '" + arg + "'"
    else:
        basis = "inferred by constant propagation"
    return value, kind, basis


def _find_init(code, resolver, match, call_end, method):
    """Locate the initialize()/init() call for a getInstance() match.

    Handles the chained form  getInstance("RSA").initialize(2048)  and the
    variable form  g = getInstance("RSA"); ... g.initialize(2048);  (searched
    to the end of the enclosing block). Returns (args text, position) or None.
    """
    close_inner, close_idx = _balanced(code, code.find("(", match.start()))
    if close_idx != -1:
        chained = re.compile(r"\s*\.\s*" + method + r"\s*\(").match(code, close_idx + 1)
        if chained:
            args, _ = _balanced(code, chained.end() - 1)
            return args, chained.start()
    prefix = code[max(0, match.start() - 160):match.start()]
    pm = re.search(r"([A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?$", prefix)
    if not pm:
        return None
    var = pm.group(1)
    enclosing = _enclosing(resolver.blocks, match.start())
    limit = enclosing[0][1] if enclosing else len(code)
    rx = re.compile(r"\b" + re.escape(var) + r"\s*\.\s*" + method + r"\s*\(")
    im = rx.search(code, call_end, limit)
    if not im:
        return None
    args, _ = _balanced(code, im.end() - 1)
    return args, im.start()


def _apply_size(finding, bits, source, basis):
    finding["key_size"] = bits
    finding["key_size_source"] = source
    finding["size_basis"] = basis
    if finding["primitive"] in ("RSA", "DSA", "DH"):
        finding["modulus_bits"] = bits


# ---- detector --------------------------------------------------------------

def detect_java(rel_path, text):
    """Find JCA crypto calls in one Java source file."""
    code, spans = mask_comments_and_find_strings(text)
    # Strings must stay readable for the API arguments, but a match that
    # STARTS inside a string literal (a sentence in quotes) is not code.
    lines = text.splitlines()
    starts = [0]
    for m in re.finditer("\n", code):
        starts.append(m.end())

    def line_of(pos):
        lo, hi = 0, len(starts)
        while lo < hi:
            mid = (lo + hi) // 2
            if starts[mid] <= pos:
                lo = mid + 1
            else:
                hi = mid
        return lo

    found = []
    resolver = _Resolver(code, spans)

    def each(rx):
        for m in rx.finditer(code):
            if not _inside(spans, m.start()):
                yield m, line_of(m.start())

    for m, ln in each(RX_KPG):
        prim = KPG_ALGOS.get(m.group(1).upper())
        if prim:
            f = _finding(rel_path, lines, ln, prim, "JAVA-KPG-" + m.group(1).upper(),
                         "KeyPairGenerator for " + m.group(1), "keygen")
            init = _find_init(code, resolver, m, m.end(), "initialize")
            if init and init[0] is not None:
                bits, source, basis = _size_from_argument(_first_arg(init[0]), resolver, init[1])
                if bits:
                    _apply_size(f, bits, source, basis)
            found.append(f)

    for m, ln in each(RX_CIPHER):
        alg, mode, pad = parse_transformation(m.group(1))
        if alg == "RSA":
            found.append(_finding(rel_path, lines, ln, "RSA", "JAVA-CIPHER-RSA",
                         "RSA cipher " + m.group(1), "encrypt", cipher_flags(alg, mode, pad)))
        elif alg.startswith("AES"):
            f = _finding(rel_path, lines, ln, "AES", "JAVA-CIPHER-AES",
                         "AES cipher " + m.group(1), "encrypt", cipher_flags(alg, mode, pad))
            sized = re.fullmatch(r"AES[_-]?(128|192|256)", alg)
            if sized:
                _apply_size(f, int(sized.group(1)), "literal", "literal in transformation")
            found.append(f)

    for m, ln in each(RX_SIG):
        v = m.group(1).upper()
        if "ECDSA" in v or "ED25519" in v or "ED448" in v or "EDDSA" in v:
            found.append(_finding(rel_path, lines, ln, "ECC", "JAVA-SIGNATURE-ECDSA",
                         "Signature " + m.group(1), "sign"))
        elif "RSA" in v:
            found.append(_finding(rel_path, lines, ln, "RSA", "JAVA-SIGNATURE-RSA",
                         "Signature " + m.group(1), "sign"))
        elif v.endswith("WITHDSA") or v == "DSA":
            found.append(_finding(rel_path, lines, ln, "DSA", "JAVA-SIGNATURE-DSA",
                         "Signature " + m.group(1), "sign"))

    for m, ln in each(RX_KA):
        prim = KA_ALGOS.get(m.group(1).upper())
        if prim:
            found.append(_finding(rel_path, lines, ln, prim,
                         "JAVA-KEYAGREEMENT-" + m.group(1).upper(),
                         "KeyAgreement " + m.group(1), "key-agreement"))

    for m, ln in each(RX_MD):
        v = m.group(1).upper()
        if v in DIGESTS:
            found.append(_finding(rel_path, lines, ln, "SHA", "JAVA-DIGEST-" + v,
                         "MessageDigest " + m.group(1), "hash",
                         ["WEAK_HASH"] if v in WEAK_DIGESTS else []))

    for m, ln in each(RX_KEYGEN):
        if m.group(1).upper().startswith("AES"):
            f = _finding(rel_path, lines, ln, "AES", "JAVA-KEYGEN-AES",
                         "KeyGenerator for AES", "keygen")
            init = _find_init(code, resolver, m, m.end(), "init")
            if init and init[0] is not None:
                bits, source, basis = _size_from_argument(_first_arg(init[0]), resolver, init[1])
                if bits:
                    _apply_size(f, bits, source, basis)
            found.append(f)

    for m, ln in each(RX_SKS):
        args = split_args(_balanced(code, m.end() - 1)[0] or "")
        alg = re.fullmatch(_STR, args[1]) if len(args) > 1 else None
        if alg and alg.group(1).upper().startswith("AES"):
            f = _finding(rel_path, lines, ln, "AES", "JAVA-SECRETKEYSPEC-AES",
                         "SecretKeySpec for AES", "key-material", confidence="medium")
            if is_java_literal_bytes(args[0]):
                add_flag(f, "HARDCODED_KEY")
            found.append(f)

    for rx, index, pid in ((RX_IV, 0, "JAVA-IV-STATIC"), (RX_GCM, 1, "JAVA-GCM-NONCE-STATIC")):
        for m, ln in each(rx):
            args = split_args(_balanced(code, m.end() - 1)[0] or "")
            if len(args) > index and is_java_literal_bytes(args[index]):
                f = _finding(rel_path, lines, ln, "AES", pid,
                             "IV / nonce written into the source", "key-material", confidence="medium")
                add_flag(f, "HARDCODED_IV")
                found.append(f)

    for rx, pid, desc in ((RX_RANDOM, "JAVA-RNG-RANDOM", "java.util.Random (not cryptographically secure)"),
                          (RX_MATH_RANDOM, "JAVA-RNG-MATH-RANDOM", "Math.random() (not cryptographically secure)"),
                          (RX_TLR, "JAVA-RNG-THREADLOCAL", "ThreadLocalRandom (not cryptographically secure)")):
        for m, ln in each(rx):
            found.append(_finding(rel_path, lines, ln, "RNG", pid, desc, "random",
                         ["INSECURE_RNG"], confidence="medium"))

    apply_basic_flags(found)
    found.sort(key=lambda f: (f["line"], f["pattern_id"]))
    return found
