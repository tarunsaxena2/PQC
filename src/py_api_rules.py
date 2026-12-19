"""
py_api_rules.py - Week 5: more Python crypto API calls, found through the syntax tree.

The regex detector reads one line and the first AST detector knows a short list of calls. This one resolves every call to
its fully qualified name through the file's imports (so `hl.sha1`, `from hashlib import md5` and `jws.sign` are all
understood) and also reads literal arguments, where the algorithm is named by a string:

    jwt.encode(..., algorithm="PS256")      RSA signature      hashlib.new("md5")      weak hash
    hmac.new(k, m, digestmod="sha1")        weak hash          rsa.sign / rsa.encrypt  python-rsa
    pkcs1_15.new(key).sign(...)             RSA signature      DES3.new / ARC4.new     legacy ciphers
    nacl.signing.SigningKey(seed)           Ed25519            padding.PSS / OAEP      RSA with the cryptography package

Why the syntax tree: a call inside a comment, a docstring or an f-string is never a Call node, so these rules cannot fire on
prose, and a name only counts if it was imported from the library it belongs to. They only ADD findings: a finding the
regex detector already made on the same line with the same rule id is not repeated (scanner.merge_ast_into_regex).

Not handled on purpose (a syntax tree cannot see them): a hash name built at run time ("sha" + "1"), getattr(hashlib, name),
importlib.import_module("Crypto.PublicKey.RSA"). They stay in data/ground_truth.yaml as known misses.
"""
import ast
import re

try:
    from astcache import parse as _parse_cached
except ImportError:
    from src.astcache import parse as _parse_cached

# A file is only parsed when one of these words appears: most files name no crypto library at all.
_ROOTS = re.compile(r"\b(?:rsa|Crypto|Cryptodome|nacl|jwt|jose|authlib|hashlib|hmac|cryptography|OpenSSL|M2Crypto|paramiko|passlib|werkzeug"
                    r"|jwcrypto|gen_key_input|uuid[35]|openssl|ssh-keygen)\b")
_PYCRYPTO = ("Crypto", "Cryptodome")
_ASYM = "cryptography.hazmat.primitives.asymmetric."
_CIPHERS = "cryptography.hazmat.primitives.ciphers.algorithms."


def _calls(table, roots, tail, rule, primitive, desc, purpose, confidence="high"):
    for root in roots:
        table[root + "." + tail] = (rule, primitive, desc, purpose, confidence)


CALLS = {}
# python-rsa (import rsa)
for _fn, _purpose in (("sign", "sign"), ("verify", "verify"), ("encrypt", "encrypt"), ("decrypt", "decrypt")):
    _calls(CALLS, ("rsa",), _fn, "RSA-%s-PYTHON-RSA" % _fn.upper(), "RSA", "RSA %s (python-rsa)" % _fn, _purpose)
# PyCryptodome signatures, RSA ciphers, key loading
for _mod in ("pkcs1_15", "pss", "PKCS1_v1_5", "PKCS1_PSS"):
    _calls(CALLS, tuple(r + ".Signature" for r in _PYCRYPTO), _mod + ".new", "RSA-SIGN-PYCRYPTODOME", "RSA",
           "RSA signature scheme (PyCryptodome)", "line", "high")
for _mod in ("PKCS1_OAEP", "PKCS1_v1_5"):
    _calls(CALLS, tuple(r + ".Cipher" for r in _PYCRYPTO), _mod + ".new", "RSA-CIPHER-PYCRYPTODOME", "RSA",
           "RSA encryption (PyCryptodome PKCS#1)", "line", "high")
for _fn in ("import_key", "importKey"):
    _calls(CALLS, tuple(r + ".PublicKey.RSA" for r in _PYCRYPTO), _fn, "RSA-IMPORT-KEY-PYCRYPTODOME", "RSA",
           "RSA key loaded (PyCryptodome)", "key-material", "medium")
    _calls(CALLS, tuple(r + ".PublicKey.ECC" for r in _PYCRYPTO), _fn, "ECC-IMPORT-KEY-PYCRYPTODOME", "ECC",
           "ECC key loaded (PyCryptodome)", "key-material", "medium")
# RSA padding objects of the cryptography package: they appear exactly where RSA signs or encrypts
for _p in ("PSS", "OAEP", "PKCS1v15"):
    CALLS[_ASYM + "padding." + _p] = ("RSA-PADDING-CRYPTOGRAPHY", "RSA", "RSA padding (%s): RSA signature or encryption" % _p, "line", "high")
# PyNaCl (Ed25519 signatures, X25519 boxes) and the public-key halves of cryptography's Ed25519 / X25519
for _tail, _purpose, _desc in (("signing.SigningKey", "sign", "Ed25519 signing key (PyNaCl)"), ("signing.SigningKey.generate", "sign", "Ed25519 key generation (PyNaCl)"),
                               ("signing.VerifyKey", "verify", "Ed25519 verify key (PyNaCl)"), ("public.Box", "key-agreement", "X25519 box (PyNaCl)"),
                               ("public.SealedBox", "encrypt", "X25519 sealed box (PyNaCl)"), ("public.PrivateKey", "key-agreement", "X25519 private key (PyNaCl)"),
                               ("public.PrivateKey.generate", "key-agreement", "X25519 key generation (PyNaCl)"), ("public.PublicKey", "key-agreement", "X25519 public key (PyNaCl)")):
    CALLS["nacl." + _tail] = ("ECC-NACL-" + _tail.split(".")[0].upper(), "ECC", _desc, _purpose, "high")
CALLS[_ASYM + "x25519.X25519PublicKey.from_public_bytes"] = ("ECC-X25519-PUBLIC", "ECC", "X25519 public key loaded", "key-agreement", "high")
CALLS[_ASYM + "ed25519.Ed25519PublicKey.from_public_bytes"] = ("ECC-ED25519-PUBLIC", "ECC", "Ed25519 public key loaded", "verify", "high")
# weak hashes
for _name in ("md5", "sha1"):
    CALLS["hashlib." + _name] = ("HASH-WEAK", "SHA", "SHA-1 / MD5 (classically broken hash)", "hash", "high")
for _name in ("SHA1", "MD5"):                                         # cryptography: hashes.SHA1() / hashes.MD5()
    CALLS["cryptography.hazmat.primitives.hashes." + _name] = ("HASH-WEAK", "SHA", "SHA-1 / MD5 (classically broken hash)", "hash", "high")
CALLS["uuid.uuid3"] = ("HASH-WEAK", "SHA", "uuid3 hashes the name with MD5 (usually not a security use)", "hash", "low")
CALLS["uuid.uuid5"] = ("HASH-WEAK", "SHA", "uuid5 hashes the name with SHA-1 (usually not a security use)", "hash", "low")
# legacy ciphers
for _root in _PYCRYPTO:
    for _cls, _prim, _rule in (("DES", "DES", "DES-NEW-PYCRYPTODOME"), ("DES3", "3DES", "DES3-NEW-PYCRYPTODOME"),
                               ("Blowfish", "BLOWFISH", "BLOWFISH-NEW-PYCRYPTODOME"), ("ARC4", "RC4", "RC4-NEW-PYCRYPTODOME")):
        CALLS["%s.Cipher.%s.new" % (_root, _cls)] = (_rule, _prim, "%s cipher (PyCryptodome): legacy, weak" % _prim, "encrypt", "high")
for _cls, _prim, _rule in (("TripleDES", "3DES", "DES3-CRYPTOGRAPHY"), ("ARC4", "RC4", "RC4-CRYPTOGRAPHY"), ("Blowfish", "BLOWFISH", "BLOWFISH-CRYPTOGRAPHY")):
    CALLS[_CIPHERS + _cls] = (_rule, _prim, "%s cipher (cryptography): legacy, weak" % _prim, "encrypt", "high")


# pyOpenSSL / M2Crypto / paramiko / passlib / cryptography key numbers. Last element: position of the key-size argument (or None).
SIZED = {}


def _sized(name, rule, primitive, desc, purpose, size_pos, confidence="high"):
    CALLS[name] = (rule, primitive, desc, purpose, confidence)
    SIZED[name] = size_pos


_sized("M2Crypto.RSA.gen_key", "RSA-GEN-M2CRYPTO", "RSA", "RSA key generation (M2Crypto)", "keygen", 0)
_sized("M2Crypto.EC.gen_params", "ECC-GEN-M2CRYPTO", "ECC", "EC key generation (M2Crypto)", "keygen", None)
_sized("paramiko.RSAKey.generate", "RSA-GEN-PARAMIKO", "RSA", "RSA key generation (paramiko)", "keygen", 0)
_sized("paramiko.DSSKey.generate", "DSA-GEN-PARAMIKO", "DSA", "DSA key generation (paramiko)", "keygen", 0)
_sized("paramiko.ECDSAKey.generate", "ECC-GEN-PARAMIKO", "ECC", "ECDSA key generation (paramiko)", "keygen", None)
for _kind, _prim in (("RSAKey", "RSA"), ("DSSKey", "DSA"), ("ECDSAKey", "ECC"), ("Ed25519Key", "ECC")):
    for _fn in ("from_private_key_file", "from_private_key"):
        CALLS["paramiko.%s.%s" % (_kind, _fn)] = ("%s-LOAD-PARAMIKO" % _prim, _prim, "%s key loaded (paramiko)" % _prim, "key-material", "medium")
CALLS["OpenSSL.crypto.sign"] = ("SIGN-PYOPENSSL", "RSA", "pyOpenSSL signature: key type not visible here, assumed RSA", "sign", "medium")
CALLS["OpenSSL.crypto.verify"] = ("VERIFY-PYOPENSSL", "RSA", "pyOpenSSL verification: key type not visible here, assumed RSA", "verify", "medium")
for _mod in ("md5_crypt", "sha1_crypt", "hex_md5", "hex_sha1", "ldap_md5", "ldap_sha1"):
    for _fn in ("hash", "verify", "using", "encrypt"):
        CALLS["passlib.hash.%s.%s" % (_mod, _fn)] = ("HASH-WEAK", "SHA", "SHA-1 / MD5 (classically broken hash)", "hash", "high")
for _cls, _rule, _prim, _desc in (("rsa.RSAPublicNumbers", "RSA-NUMBERS-CRYPTOGRAPHY", "RSA", "RSA key built from numbers"),
                                  ("rsa.RSAPrivateNumbers", "RSA-NUMBERS-CRYPTOGRAPHY", "RSA", "RSA key built from numbers"),
                                  ("ec.EllipticCurvePublicNumbers", "ECC-NUMBERS-CRYPTOGRAPHY", "ECC", "EC key built from numbers"),
                                  ("ec.EllipticCurvePrivateNumbers", "ECC-NUMBERS-CRYPTOGRAPHY", "ECC", "EC key built from numbers")):
    CALLS[_ASYM + _cls] = (_rule, _prim, _desc, "key-material", "medium")
CALLS[_ASYM + "dsa.generate_parameters"] = ("DSA-PARAMS-CRYPTOGRAPHY", "DSA", "DSA parameter generation", "keygen", "high")
SIZED[_ASYM + "dsa.generate_parameters"] = 0

# JWT: the algorithm is a string in the call. (module call, keyword, purpose)
JWT_CALLS = {"jwt.encode": ("algorithm", "sign", 2), "jwt.decode": ("algorithms", "verify", 2),
             "jose.jws.sign": ("algorithm", "sign", 3), "jose.jws.verify": ("algorithms", "verify", 2),
             "jose.jwt.encode": ("algorithm", "sign", 3), "jose.jwt.decode": ("algorithms", "verify", 2)}
AUTHLIB_CALLS = {"authlib.jose.jwt.encode": "sign", "authlib.jose.jws.serialize_compact": "sign"}    # the algorithm is "alg" in the header dict
HASH_CALLS_WITH_NAME = {"hashlib.new": 0, "hashlib.pbkdf2_hmac": 0}      # first argument is the hash name
HMAC_CALLS = {"hmac.new": 2, "hmac.digest": 2, "hmac.HMAC": 2}           # digestmod: third argument or the keyword
_WEAK_NAMES = {"md5", "sha1", "sha-1"}
_LINE_PURPOSE = (("sign", ".sign("), ("verify", ".verify("), ("decrypt", ".decrypt("), ("encrypt", ".encrypt("))


def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return list(reversed(parts))
    return None


def _aliases(tree):
    out = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                out[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for a in node.names:
                if a.name != "*":
                    out[a.asname or a.name] = node.module + "." + a.name
    return out


def _qualified(node, aliases):
    parts = _dotted(node)
    if not parts:
        return None
    head = aliases.get(parts[0])
    return ".".join(([head] if head else [parts[0]]) + parts[1:])


_NAMED = {}      # name -> set of string literals assigned to it, for the file being read (set by detect_api_rules)


def _strings(node):
    """String literals the expression stands for: a literal, a list of them, or a name that is only ever assigned literals."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.Name) and node.id in _NAMED:
        return sorted(_NAMED[node.id])
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
    return []


def _named_strings(tree):
    """name -> literals, but only for names whose every assignment in the file is a string literal."""
    seen, dirty = {}, set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        seen.setdefault(target.id, set()).add(node.value.value)
                    else:
                        dirty.add(target.id)
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign, ast.For, ast.comprehension)):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                    dirty.add(sub.id)
    return {k: v for k, v in seen.items() if k not in dirty}


def _jwt_primitive(alg):
    a = alg.strip()
    if re.fullmatch(r"(?:RS|PS)(?:256|384|512)", a):
        return "RSA"
    if re.fullmatch(r"ES(?:256K?|384|512)", a) or a in ("EdDSA", "Ed25519", "Ed448"):
        return "ECC"
    return None


def _weak_name(node, aliases):
    """True when the expression names MD5 / SHA-1: a string, or hashlib.md5 / hashlib.sha1 itself."""
    if any(s.lower() in _WEAK_NAMES for s in _strings(node)):
        return True
    return (_qualified(node, aliases) or "") in ("hashlib.md5", "hashlib.sha1", "Crypto.Hash.MD5", "Crypto.Hash.SHA1",
                                                 "Cryptodome.Hash.MD5", "Cryptodome.Hash.SHA1")


def _finding(rel_path, lines, line_no, rule, primitive, desc, purpose, confidence, size=None):
    snippet = lines[line_no - 1].strip()[:200] if 1 <= line_no <= len(lines) else ""
    if purpose == "line":                                    # decided from the method called on that line
        purpose = next((p for p, needle in _LINE_PURPOSE if needle in snippet), "unknown")
        if rule == "RSA-CIPHER-PYCRYPTODOME" and purpose not in ("encrypt", "decrypt"):
            purpose = "encrypt"
    return {"file": rel_path, "line": line_no, "primitive": primitive, "pattern_id": rule, "description": desc,
            "confidence": confidence, "key_size": size, "modulus_bits": size if primitive in ("RSA", "DSA") else None,
            "size_basis": "literal in call" if size else None, "key_size_source": "literal" if size else "unknown",
            "snippet": snippet, "detector": "ast", "usage_purpose": purpose}


def _cli_findings(rel_path, lines, line_no, command):
    """Run the scanner's command-line patterns (openssl genrsa, ssh-keygen -t ...) on a command given as a list."""
    try:
        import scanner
    except ImportError:
        from src import scanner
    found = []
    for pat in scanner.ALL_PATTERNS:
        if pat["id"] in ("RSA-GEN-OPENSSL-CLI", "RSA-GEN-SSHKEYGEN", "ECC-CLI") and pat["compiled"].search(command):
            found.append(_finding(rel_path, lines, line_no, pat["id"], pat["primitive"], pat["desc"], "keygen", pat["confidence"]))
    return found


def detect_api_rules(rel_path, text):
    """Findings from the rules above. [] when nothing matches or the file does not parse (the regex result stands then)."""
    if not _ROOTS.search(text):
        return []
    try:
        tree = _parse_cached(text)
    except (SyntaxError, ValueError, RecursionError):
        return []
    aliases = _aliases(tree)
    _NAMED.clear()
    _NAMED.update(_named_strings(tree))
    lines = text.splitlines()
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _qualified(node.func, aliases) or ""
        # jwt.PyJWT().encode(...): the method of an instance made on the spot
        if not name and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Call):
            made = _qualified(node.func.value.func, aliases) or ""
            if made == "jwt.PyJWT":
                name = "jwt." + node.func.attr
        # pyOpenSSL: key.generate_key(crypto.TYPE_RSA, 2048): the type constant says what is generated
        if isinstance(node.func, ast.Attribute) and node.func.attr == "generate_key" and node.args:
            kind = _qualified(node.args[0], aliases) or ""
            prim = {"OpenSSL.crypto.TYPE_RSA": "RSA", "OpenSSL.crypto.TYPE_DSA": "DSA"}.get(kind)
            if prim:
                size = node.args[1].value if len(node.args) > 1 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, int) else None
                out.append(_finding(rel_path, lines, node.lineno, "%s-GEN-PYOPENSSL" % prim, prim, "%s key generation (pyOpenSSL)" % prim, "keygen", "high", size))
        hit = CALLS.get(name)
        if hit:
            size = None
            pos = SIZED.get(name)
            if pos is not None and len(node.args) > pos and isinstance(node.args[pos], ast.Constant) and isinstance(node.args[pos].value, int):
                size = node.args[pos].value
            for kw in node.keywords:
                if pos is not None and kw.arg in ("key_size", "bits", "nbits") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int):
                    size = kw.value.value
            out.append(_finding(rel_path, lines, node.lineno, *hit, size=size))
        if name in JWT_CALLS:
            keyword, purpose, pos = JWT_CALLS[name]
            value = next((kw.value for kw in node.keywords if kw.arg == keyword), None)
            if value is None and len(node.args) > pos:
                value = node.args[pos]
            if value is not None:
                for primitive in sorted({_jwt_primitive(a) for a in _strings(value)} - {None}):
                    out.append(_finding(rel_path, lines, node.lineno, "JWT-%s-ALG" % primitive, primitive,
                                        "JWT signed or verified with an %s algorithm" % primitive, purpose, "high"))
        if name in AUTHLIB_CALLS and node.args and isinstance(node.args[0], ast.Dict):
            for k, v in zip(node.args[0].keys, node.args[0].values):
                if isinstance(k, ast.Constant) and k.value == "alg":
                    for primitive in sorted({_jwt_primitive(a) for a in _strings(v)} - {None}):
                        out.append(_finding(rel_path, lines, node.lineno, "JWT-%s-ALG" % primitive, primitive,
                                            "JWT signed with an %s algorithm" % primitive, AUTHLIB_CALLS[name], "high"))
        if name in HASH_CALLS_WITH_NAME and len(node.args) > HASH_CALLS_WITH_NAME[name] and \
                _weak_name(node.args[HASH_CALLS_WITH_NAME[name]], aliases):
            out.append(_finding(rel_path, lines, node.lineno, *CALLS["hashlib.sha1"]))
        if name in HMAC_CALLS:
            arg = next((kw.value for kw in node.keywords if kw.arg == "digestmod"), None)
            if arg is None and len(node.args) > HMAC_CALLS[name]:
                arg = node.args[HMAC_CALLS[name]]
            if arg is not None and _weak_name(arg, aliases):
                out.append(_finding(rel_path, lines, node.lineno, *CALLS["hashlib.sha1"]))
        # a weak hash handed to any call as digestmod= / hmac_hash_module= (PBKDF2, HMAC, ...)
        for kw in node.keywords:
            if kw.arg in ("digestmod", "hmac_hash_module") and name not in HMAC_CALLS and _weak_name(kw.value, aliases):
                out.append(_finding(rel_path, lines, node.lineno, *CALLS["hashlib.sha1"]))
        # a command line given as a list: subprocess.run(["openssl", "genrsa", "2048"]) is the string rule's text, split
        if name.startswith("subprocess.") and node.args and isinstance(node.args[0], (ast.List, ast.Tuple)):
            words = [e.value for e in node.args[0].elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            if words:
                out.extend(_cli_findings(rel_path, lines, node.lineno, " ".join(words)))
        # python-gnupg: gen_key_input(key_type="RSA", key_length=4096); jwcrypto: JWK.generate(kty="RSA", size=2048)
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        if attr == "gen_key_input" or name == "jwcrypto.jwk.JWK.generate":
            kind_kw, size_kw = ("key_type", "key_length") if attr == "gen_key_input" else ("kty", "size")
            kind = next((v for k, v in ((kw.arg, kw.value) for kw in node.keywords) if k == kind_kw), None)
            size_node = next((v for k, v in ((kw.arg, kw.value) for kw in node.keywords) if k == size_kw), None)
            size = size_node.value if isinstance(size_node, ast.Constant) and isinstance(size_node.value, int) else None
            prim = {"RSA": "RSA", "DSA": "DSA", "ELG": "DH", "EC": "ECC", "ECDSA": "ECC", "EDDSA": "ECC", "ECDH": "ECC", "OKP": "ECC"}
            for value in (_strings(kind) if kind is not None else []):
                if value.upper() in prim:
                    p = prim[value.upper()]
                    out.append(_finding(rel_path, lines, node.lineno, "%s-GEN-KEYTOOL" % p, p, "%s key generation (gnupg / jwcrypto)" % p, "keygen", "high", size))
        if name.endswith("generate_password_hash"):          # werkzeug / flask: method="pbkdf2:sha1"
            method = next((kw.value for kw in node.keywords if kw.arg == "method"), None)
            if method is not None and any(w in m.lower() for m in _strings(method) for w in ("sha1", "md5")):
                out.append(_finding(rel_path, lines, node.lineno, *CALLS["hashlib.sha1"]))
    return out
