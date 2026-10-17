"""
purpose.py - what a cryptographic call is USED for (Solo plan, Day 11).

usage_purpose is one of:
    keygen, encrypt, decrypt, sign, verify, key-agreement, hash, random, key-material, unknown

When the API makes the use unambiguous, the purpose says what the key is FOR
(an Ed25519 key is for signing, an X25519 key for key agreement); otherwise a
generator call is plain "keygen".

Java and JavaScript detectors set it themselves from the API they match. For
every other finding (Python regex / AST patterns) tag_purpose() sets it from the
pattern id, then refines it from the line (pow(c, d, n) is a decryption, a
VerifyingKey is a verification). Import lines and constants such as 65537 do not
say how a key is used, so they stay "unknown" instead of being guessed.
"""
import re

PURPOSES = ("keygen", "encrypt", "decrypt", "sign", "verify", "key-agreement",
            "hash", "random", "key-material", "unknown")

_BY_PATTERN = {
    # RSA
    "RSA-GEN-PYCRYPTODOME": "keygen", "RSA-GEN-CRYPTOGRAPHY": "keygen", "RSA-GEN-PYTHON-RSA": "keygen",
    "RSA-GEN-JAVA": "keygen", "RSA-GEN-OPENSSL-CLI": "keygen", "RSA-GEN-SSHKEYGEN": "keygen",
    "RSA-MANUAL-PRIME": "keygen", "RSA-MANUAL-PRIME-LIB": "keygen", "RSA-MANUAL-PRIME-ISPRIME": "keygen",
    "RSA-MANUAL-PHI": "keygen", "RSA-MANUAL-MODULUS": "keygen", "RSA-MANUAL-MODINV": "keygen",
    "RSA-MANUAL-INVFUNC": "keygen", "RSA-WRAPPER-CALL": "keygen",
    "RSA-CIPHER-JAVA": "encrypt", "RSA-PEM-KEY": "key-material",
    "RSA-MODEXP": "unknown", "RSA-MANUAL-MODPOW-OP": "unknown",       # refined from the line
    "RSA-PUBLIC-EXP": "unknown",
    "RSA-IMPORT-PYCRYPTODOME": "unknown", "RSA-IMPORT-PYTHON-RSA": "unknown",
    "RSA-IMPORT-CRYPTOGRAPHY": "unknown",
    # ECC / DSA / DH
    "ECC-GEN-CRYPTOGRAPHY": "keygen", "ECC-GEN-PYCRYPTODOME": "keygen", "ECC-GEN-JAVA": "keygen",
    "ECC-CURVE-NAME": "keygen", "ECC-CURVE-PNAME": "keygen", "ECC-CLI": "keygen",
    "ECC-ECDSA": "sign", "ECC-EDDSA": "sign", "ECC-ECDH": "key-agreement", "ECC-IMPORT": "unknown",
    "DSA-GEN": "keygen", "DH-GEN": "keygen",
    # AES
    "AES-NEW": "encrypt", "AES-CRYPTOGRAPHY": "encrypt", "AES-JAVA": "encrypt", "AES-FERNET": "encrypt",
    "AES-ECB": "encrypt", "AES-VARIANT": "encrypt", "AES-IMPORT": "unknown",
    # hashes
    "HASH-SHA2-HASHLIB": "hash", "HASH-SHA3-HASHLIB": "hash", "HASH-HASHLIB-NEW": "hash",
    "HASH-SHA2-PYCRYPTODOME": "hash", "HASH-SHA2-JAVA": "hash", "HASH-SHA2-CLI": "hash",
    "HASH-WEAK": "hash",
}

_POW = re.compile(r"\bpow\s*\(\s*(\w+)\s*,\s*(\w+)\s*,")
_POWOP = re.compile(r"\(?\s*(\w+)\s*\*\*\s*(\w+)\s*\)?\s*%")
_PUB_EXP = re.compile(r"^(e|e\d*|pub\w*|public\w*|\w*_e|exp\w*)$", re.I)
_PRIV_EXP = re.compile(r"^(d|d\d*|priv\w*|private\w*|\w*_d|dp|dq)$", re.I)
_SIGNATURE_WORD = re.compile(r"sig|hash|digest", re.I)


def _refine_modexp(snippet):
    """pow(base, exponent, n): decide from the exponent's and base's names."""
    m = _POW.search(snippet) or _POWOP.search(snippet)
    if not m:
        return "unknown"
    base, exp = m.group(1), m.group(2)
    signature_like = bool(_SIGNATURE_WORD.search(base))
    if _PRIV_EXP.match(exp):
        return "sign" if signature_like else "decrypt"
    if _PUB_EXP.match(exp):
        return "verify" if signature_like else "encrypt"
    return "unknown"


def purpose_for(pattern_id, snippet=""):
    """Purpose of a finding from its pattern id and source line."""
    purpose = _BY_PATTERN.get(pattern_id, "unknown")
    if pattern_id in ("RSA-MODEXP", "RSA-MANUAL-MODPOW-OP"):
        return _refine_modexp(snippet)
    if pattern_id == "ECC-ECDSA" and "VerifyingKey" in snippet:
        return "verify"
    return purpose


def tag_purpose(finding):
    """Set usage_purpose unless a detector already did. Returns the finding."""
    if finding.get("usage_purpose") in (None, "", "unknown"):
        finding["usage_purpose"] = purpose_for(finding.get("pattern_id", ""), finding.get("snippet", ""))
    return finding
