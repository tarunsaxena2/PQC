"""
patch_templates_py_more.py - more Python templates (Solo plan, Day 18).

    key agreement   ECDH / X25519 / DH  exchange(...)        -> ML-KEM-768 encapsulation
    AES-128         key created with 16 bytes / 128 bits     -> 32 bytes / 256 bits
    weak hash       hashlib.md5 / sha1, Crypto MD5 / SHA1     -> SHA-256

Every function returns a Rewrite (a patch), a str (recognised but unsafe to patch, with the reason)
or None (not the shape this template handles).
"""
import ast
import os

from patch_core import Rewrite, register, replace_span
from patch_templates_py import (DEPS, HELPER_NAME, HELPER_SOURCE, _name, _on_line, _parse, _seg)

IMPORT_KEX = "from pqc_hybrid import kem_encapsulate, kem_decapsulate"


def _helper_files(finding):
    folder = os.path.dirname(finding.get("file") or "")
    return {os.path.join(folder, HELPER_NAME).replace("\\", "/"): HELPER_SOURCE}


# ---------------------------------------------------------------------------
# ECDH / X25519 / DH  ->  ML-KEM-768
# ---------------------------------------------------------------------------
@register("python", "ECC", "key-agreement")
@register("python", "DH", "key-agreement")
def kem_agreement(source, finding):
    tree = _parse(source)
    if tree is None:
        return None
    nodes = _on_line(tree, finding["line"])
    for call in nodes:
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                and call.func.attr == "exchange" and not call.keywords):
            continue
        if len(call.args) == 2 and "ECDH" in (_seg(source, call.args[0]) or ""):
            peer = _seg(source, call.args[1])
        elif len(call.args) == 1:
            peer = _seg(source, call.args[0])
        else:
            continue
        stmt = next((n for n in nodes if isinstance(n, ast.Assign) and n.value is call
                     and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)), None)
        ret = next((n for n in nodes if isinstance(n, ast.Return) and n.value is call), None)
        if stmt is not None:
            target = stmt.targets[0].id
            new_line = replace_span(source, stmt, "%s, kem_ct = kem_encapsulate(%s)" % (target, peer))
        elif ret is not None:
            new_line = replace_span(source, call, "kem_encapsulate(%s)" % peer)
        else:
            return ("The key-exchange result is used inside a larger expression. Move it into its own "
                    "assignment first (shared = ...exchange(...)), then the patch can be generated.")
        notes = [
            "This is a protocol change, not a drop-in swap: ML-KEM is not symmetric like ECDH. The side "
            "that holds the peer's ML-KEM public (encapsulation) key runs kem_encapsulate(), keeps the "
            "shared secret and SENDS kem_ct to the peer; the peer runs "
            "shared = kem_decapsulate(dk, kem_ct) with its decapsulation key.",
            "%s must now be an ML-KEM-768 encapsulation key (1184 bytes). Create key pairs with "
            "pqc_hybrid.generate_keypair() instead of an EC/DH key pair." % peer,
            ("The line now returns the pair (shared_secret, kem_ct): callers must unpack it."
             if ret is not None else "kem_ct is a new variable: send it to the peer (1088 bytes)."),
            "A KEM does not authenticate the peer. Keep (or add) signatures or certificates, and consider a "
            "hybrid with X25519 during the transition. Derive session keys from the shared secret with "
            "HKDF as before.",
            "Install: pip install kyber-py cryptography. kyber-py is educational pure Python; production "
            "should use liboqs, OpenSSL 3.5+ or BouncyCastle.",
        ]
        return Rewrite(line=finding["line"], after_line=new_line, imports=[IMPORT_KEX], deps=list(DEPS),
                       notes=notes, added_files=_helper_files(finding), template="kem_agreement")
    return None


# ---------------------------------------------------------------------------
# AES-128  ->  AES-256   (changes where the key is created)
# ---------------------------------------------------------------------------
_RANDOM_BYTES = {"urandom", "get_random_bytes", "token_bytes"}


def _aes_key_arg(call):
    """The key argument if `call` constructs an AES cipher, else None."""
    f = call.func
    is_aes = (isinstance(f, ast.Attribute) and f.attr == "new" and _name(f.value) == "AES") \
        or _name(f) in ("AESGCM", "AESCCM", "AESSIV") \
        or (isinstance(f, ast.Attribute) and f.attr == "AES" and _name(f.value) == "algorithms")
    if is_aes and call.args:
        return call.args[0]
    return None


def _key_creation(node):
    """(constant_node, bits) when node creates a key of a fixed size, else None."""
    if not isinstance(node, ast.Call):
        return None
    f = node.func
    fname = f.attr if isinstance(f, ast.Attribute) else _name(f)
    if fname in _RANDOM_BYTES and len(node.args) == 1 and isinstance(node.args[0], ast.Constant) \
            and isinstance(node.args[0].value, int):
        return node.args[0], node.args[0].value * 8
    if fname == "generate_key":
        for kw in node.keywords:
            if kw.arg == "bit_length" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int):
                return kw.value, kw.value.value
    return None


@register("python", "AES", "encrypt")
@register("python", "AES", "decrypt")
def aes_256_key(source, finding):
    tree = _parse(source)
    if tree is None:
        return None
    for call in _on_line(tree, finding["line"]):
        if not isinstance(call, ast.Call):
            continue
        if _name(call.func) == "Fernet":
            return ("Fernet is fixed to AES-128-CBC with HMAC and has no 256-bit option. Replace it with "
                    "AESGCM and a 32-byte key (AESGCM.generate_key(bit_length=256)); that changes the token "
                    "format, so this is not patched automatically.")
        key = _aes_key_arg(call)
        if key is None:
            continue
        if isinstance(key, ast.Constant):
            size = len(key.value) * 8 if isinstance(key.value, (bytes, str)) else "?"
            return ("The key is a hard-coded literal (%s bits). Move it out of the source into a secret store "
                    "and generate a 32-byte key there; a literal cannot be upgraded automatically." % size)
        if not isinstance(key, ast.Name):
            return "The key is built by an expression the template does not follow; create it with 32 bytes."
        defs = [n for n in ast.walk(tree) if isinstance(n, ast.Assign) and len(n.targets) == 1
                and _name(n.targets[0]) == key.id]
        if not defs:
            return ("The key `%s` is created elsewhere (parameter or import): generate 32 bytes where it is "
                    "created." % key.id)
        creations = [(d, _key_creation(d.value)) for d in defs]
        found = [(d, c) for d, c in creations if c]
        if len(defs) != 1 or len(found) != 1:
            return "The key `%s` is assigned more than once or not from a fixed-size call; check it by hand." % key.id
        d, (const, bits) = found[0]
        if bits >= 256:
            return "The key `%s` already has %d bits: nothing to change." % (key.id, bits)
        if bits != 128:
            return "The key `%s` has %d bits, not 128; the template only upgrades 128-bit keys." % (key.id, bits)
        if d.lineno != d.end_lineno:
            return "The key creation spans several lines; change 16 to 32 bytes (or 128 to 256 bits) by hand."
        new_val = "256" if isinstance(d.value.func, ast.Attribute) and d.value.func.attr == "generate_key" else "32"
        notes = [
            "Key `%s` is now %s bytes. Everything that stores or loads this key (key file, KMS, database "
            "column, config) must hold 32 bytes." % (key.id, 32),
            "Data encrypted under the old 128-bit key must be re-encrypted: a 256-bit key cannot decrypt "
            "it.",
            "AES-256 keeps about 128-bit security against Grover's algorithm (AES-128 drops to about 64).",
        ]
        if "ECB" in (finding.get("flags") or []):
            notes.append("The mode is ECB, which leaks patterns even with a 256-bit key: switch to AES-GCM too.")
        return Rewrite(line=d.lineno, after_line=replace_span(source, const, new_val), notes=notes,
                       template="aes_256_key")
    return None


# ---------------------------------------------------------------------------
# SHA-1 / MD5  ->  SHA-256
# ---------------------------------------------------------------------------
_WEAK = {"md5", "sha1"}
_STRONG = {"sha224", "sha256", "sha384", "sha512"}
_WEAK_CRYPTO = {"MD5", "SHA1", "SHA"}          # Crypto.Hash module names


@register("python", "SHA", "hash")
def sha256_replacement(source, finding):
    tree = _parse(source)
    if tree is None:
        return None
    for call in _on_line(tree, finding["line"]):
        if not isinstance(call, ast.Call):
            continue
        f = call.func
        imports = []
        if (isinstance(f, ast.Attribute) and _name(f.value) == "hashlib"
                and (f.attr in _STRONG or f.attr.startswith(("sha3_", "blake2")))):
            return "hashlib.%s is already a strong hash (SHA-2 / SHA-3 family): nothing to change." % f.attr
        if isinstance(f, ast.Attribute) and _name(f.value) == "hashlib" and f.attr in _WEAK:
            new_line = replace_span(source, f, "hashlib.sha256")
        elif (isinstance(f, ast.Attribute) and _name(f.value) == "hashlib" and f.attr == "new" and call.args
              and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str)
              and call.args[0].value.lower().replace("-", "") in _WEAK):
            arg = call.args[0]
            quote = (_seg(source, arg) or '"')[0]
            new_line = replace_span(source, arg, "%ssha256%s" % (quote, quote))
        elif isinstance(f, ast.Attribute) and f.attr == "new" and _name(f.value) in _WEAK_CRYPTO:
            new_line = replace_span(source, f, "SHA256.new")
            imports = ["from Crypto.Hash import SHA256"]
        else:
            continue
        notes = [
            "Digests get longer: MD5 16 bytes (32 hex) and SHA-1 20 bytes (40 hex) become 32 bytes (64 hex). "
            "Check database columns, stored hashes, file names, signatures and anything compared with a "
            "digest computed before the migration.",
            "If this hash protects passwords, SHA-256 is not the fix: use a password hash (argon2, scrypt, "
            "bcrypt). If it is only a checksum or cache key with no security role, you may keep it.",
        ]
        return Rewrite(line=finding["line"], after_line=new_line, imports=imports, notes=notes,
                       template="sha256")
    return None
