"""
recommend.py - the PQC recommendation engine (Solo plan, Day 14).

One place decides what a finding should become, from WHAT it is (primitive) and
HOW it is used (purpose), so the CBOM, the website and the reports can never
disagree:

    RSA / ECC   encryption       -> ML-KEM-768 + AES-256-GCM        (FIPS 203)
                key agreement    -> ML-KEM-768                       (FIPS 203)
                signature        -> ML-DSA-65, SLH-DSA for long-lived (FIPS 204/205)
                purpose unknown  -> "ML-KEM-768 or ML-DSA-65, depending on use"
    DSA                          -> ML-DSA-65      (DSA can only sign)
    DH                           -> ML-KEM-768     (DH can only agree on keys)
    AES                          -> AES-256-GCM    (keep 256-bit keys, never ECB)
    SHA / MD5                    -> keep SHA-256+; MD5 / SHA-1 -> SHA-256 / SHA3-256
    DES / 3DES / RC4 / Blowfish  -> AES-256-GCM
    random (Random, Math.random) -> a CSPRNG

A signature is never given ML-KEM and a key exchange is never given ML-DSA:
a KEM cannot sign and a signature scheme cannot encapsulate a key. When the
scanner cannot tell the purpose, the answer says so instead of guessing.

recommend(...)     one recommendation (a dict)
recommend_for(m)   the same, read from a finding / mapped finding
combine(recs)      merge the recommendations of one CBOM entry's findings
"""

PUBLIC_KEY = ("RSA", "ECC", "DH", "DSA")
CONFIDENTIALITY = ("encrypt", "decrypt")
KEY_EXCHANGE = ("key-agreement",)
SIGNATURE = ("sign", "verify")

REPLACES = ("encryption", "key-exchange", "signature", "symmetric-encryption",
            "hash", "randomness", "unknown", "mixed")
ACTIONS = ("fix-now", "migrate", "review", "keep")        # most urgent first

# Weaknesses that are exploitable without any quantum computer.
CLASSICAL_FLAGS = {
    "NO_PADDING": "textbook RSA has no padding",
    "PKCS1_V15": "PKCS#1 v1.5 encryption padding is attackable",
    "ECB": "ECB mode leaks plaintext patterns",
    "WEAK_HASH": "MD5 / SHA-1 are collision-broken",
    "INSECURE_RNG": "the random source is not cryptographic",
    "HARDCODED_KEY": "the key is written into the source",
    "HARDCODED_IV": "the IV / nonce is written into the source",
    "SMALL_KEY": "the key is below the classical minimum",
}

_FIPS203, _FIPS204, _FIPS205 = "NIST FIPS 203", "NIST FIPS 204", "NIST FIPS 205"
_AES_STD = "NIST FIPS 197 / SP 800-38D"


def _rec(algorithm, standard, rationale, replaces, action, summary=None, alternatives=()):
    return {"algorithm": algorithm, "standard": standard, "rationale": rationale,
            "replaces_purpose": replaces, "action": action,
            "alternatives": list(alternatives), "summary": summary or algorithm}


def _public_key_role(canonical, purpose):
    """What the key is for: encryption, key-exchange, signature or unknown."""
    if canonical == "DSA":
        return "signature"                     # DSA cannot encrypt
    if canonical == "DH":
        return "key-exchange"                  # DH cannot sign or encrypt
    if purpose in CONFIDENTIALITY:
        return "encryption"
    if purpose in KEY_EXCHANGE:
        return "key-exchange"
    if purpose in SIGNATURE:
        return "signature"
    return "unknown"


def _public_key(canonical, purpose):
    role = _public_key_role(canonical, purpose)
    if role == "encryption":
        return _rec(
            "ML-KEM-768 + AES-256-GCM", _FIPS203 + " + FIPS 197",
            "ML-KEM is a key-encapsulation mechanism: use it to establish a shared secret, "
            "then encrypt the data with AES-256-GCM. Do not use a KEM to encrypt bulk data "
            "directly. Parameter set 768 targets NIST security category 3. Recorded "
            "ciphertext is exposed to harvest-now-decrypt-later attacks.",
            "encryption", "migrate", "ML-KEM-768 + AES-256-GCM (FIPS 203)",
            ["Hybrid X25519MLKEM768 while both sides migrate", "ML-KEM-1024 for NIST category 5"])
    if role == "key-exchange":
        return _rec(
            "ML-KEM-768", _FIPS203,
            "ML-KEM replaces Diffie-Hellman / ECDH key agreement. The shared secret it "
            "produces feeds a symmetric key. Recorded key exchanges are exposed to "
            "harvest-now-decrypt-later attacks.",
            "key-exchange", "migrate", "ML-KEM-768 (FIPS 203); hybrid X25519MLKEM768 during transition",
            ["Hybrid X25519MLKEM768 while both sides migrate", "ML-KEM-1024 for NIST category 5"])
    if role == "signature":
        return _rec(
            "ML-DSA-65", _FIPS204,
            "ML-DSA replaces RSA, DSA and elliptic-curve signatures. Parameter set 65 targets "
            "NIST security category 3. Signatures are only forgeable once a quantum computer "
            "exists (there is no harvest-now-decrypt-later for signatures), so they migrate "
            "after confidentiality.",
            "signature", "migrate", "ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived or firmware signatures",
            ["SLH-DSA (FIPS 205): hash-based, minimal assumptions; use for long-lived signatures "
             "and firmware, at the cost of larger signatures"])
    return _rec(
        "ML-KEM-768 (encryption / key exchange) or ML-DSA-65 (signatures)", _FIPS203 + " / FIPS 204",
        "The scanner could not tell how this key is used. Encryption and key exchange go to "
        "ML-KEM-768 (with AES-256-GCM for the data); signatures go to ML-DSA-65. A KEM cannot "
        "sign and a signature scheme cannot encrypt, so the right one depends on the use.",
        "unknown", "migrate", None,
        ["Read the code around the finding to see whether the key signs or encrypts"])


def _symmetric(bits, flags):
    ecb = "ECB" in flags
    secrets = [f for f in ("HARDCODED_KEY", "HARDCODED_IV") if f in flags]
    if bits is not None and bits >= 256 and not ecb:
        action, algorithm, summary = "keep", "AES-256-GCM", "Keep AES-256; use GCM, not ECB"
        rationale = ("AES-256 keeps about 128-bit security against Grover's algorithm, so no new "
                     "algorithm is needed. Use an authenticated mode such as GCM.")
        if secrets:                    # the algorithm is fine, the handling of the key is not
            action = "fix-now"
            summary = "Keep AES-256-GCM; remove the hard-coded key / IV"
            rationale += (" Fix first: the key or IV is written into the source (load the key from a "
                          "key store and generate a fresh IV for every message).")
    else:
        action = "fix-now" if (ecb or secrets) else ("migrate" if bits is not None else "review")
        algorithm, summary = "AES-256-GCM", "AES-256-GCM (256-bit keys, never ECB)"
        rationale = ("Grover's algorithm halves the effective key size: AES-128 keeps about 64-bit "
                     "security against a quantum attacker, AES-256 about 128-bit. Use 256-bit keys "
                     "and an authenticated mode (GCM); ECB mode must not be used.")
    return _rec(algorithm, _AES_STD, rationale, "symmetric-encryption", action, summary)


def _hash(bits, flags):
    if "WEAK_HASH" in flags:
        return _rec("SHA-256 or SHA3-256", "NIST FIPS 180-4 / FIPS 202",
                    "MD5 and SHA-1 are collision-broken today, with or without a quantum computer. "
                    "Use SHA-256 or SHA3-256 (SHA-384 or larger for long-term protection).",
                    "hash", "fix-now", "SHA-256 or SHA3-256 (SHA-384+ for long-term)")
    if bits is not None and bits < 256:
        return _rec("SHA-256 or SHA3-256", "NIST FIPS 180-4 / FIPS 202",
                    "A digest shorter than 256 bits gives under 128-bit security against Grover's "
                    "algorithm. Use SHA-256, SHA3-256 or larger.",
                    "hash", "migrate", "SHA-256 or SHA3-256")
    return _rec("SHA-256 or larger (SHA-2 / SHA-3)", "NIST FIPS 180-4 / FIPS 202",
                "Grover's algorithm halves preimage resistance; a 256-bit or larger output keeps "
                "about 128-bit security.", "hash", "keep", "Keep SHA-256 or larger")


def recommend(canonical, purpose=None, flags=(), key_bits=None, primitive=""):
    """The recommendation for one use of one primitive.

    canonical  RSA / ECC / DH / DSA / AES / SHA / 3DES / ... (None if unrecognised)
    purpose    keygen, encrypt, decrypt, sign, verify, key-agreement, hash, ... or None
    flags      edge-case flags of the finding (NO_PADDING, ECB, WEAK_HASH, ...)
    key_bits   key size, modulus size or digest size when known
    """
    import quantum_mapper as qm                       # lazy: avoids an import cycle
    flags = set(flags or ())
    if canonical in PUBLIC_KEY:
        rec = _public_key(canonical, purpose)
        weak = sorted(f for f in flags if f in CLASSICAL_FLAGS)
        if weak:
            rec["action"] = "fix-now"
            rec["rationale"] += " Fix first: " + "; ".join(CLASSICAL_FLAGS[f] for f in weak) + \
                                " (exploitable without a quantum computer)."
        return rec
    if canonical == "AES":
        return _symmetric(key_bits, flags)
    if canonical == "SHA":
        return _hash(key_bits, flags)
    if canonical in qm.LEGACY_CIPHERS:
        return _rec("AES-256-GCM", _AES_STD,
                    "This cipher is already weak classically, so replace it now. AES-256 is also "
                    "comfortable against Grover's algorithm.",
                    "symmetric-encryption", "fix-now", "AES-256-GCM (replace the legacy cipher)")
    if primitive == "RNG" or "INSECURE_RNG" in flags:
        return _rec("A cryptographically secure random source", "NIST SP 800-90A",
                    "Use SecureRandom (Java), crypto.randomBytes / crypto.getRandomValues (JavaScript) "
                    "or the secrets module (Python) for anything security related.",
                    "randomness", "fix-now", "Use a CSPRNG (SecureRandom, crypto.randomBytes, secrets)")
    return _rec("Manual review", "n/a", "The primitive is not recognised, so no recommendation is made.",
                "unknown", "review", "Manual review")


def recommend_for(item):
    """recommend() read from a finding or a mapped finding (a dict)."""
    bits = item.get("size_used_bits")
    if bits is None:
        bits = item.get("key_size")
    return recommend(item.get("canonical_primitive"), item.get("usage_purpose"),
                     item.get("flags") or (), bits, item.get("primitive", ""))


def combine(recs):
    """Merge the recommendations of all findings in one CBOM entry.

    One use (even if some findings also carry a classical weakness) -> the most urgent
    recommendation. Different uses (some findings sign, some encrypt) -> replaces_purpose
    "mixed" and the details listed in by_purpose.
    """
    if not recs:
        raise ValueError("combine() needs at least one recommendation")
    groups = {}                                          # (replaces, algorithm) -> [recs]
    for r in recs:
        groups.setdefault((r["replaces_purpose"], r["algorithm"]), []).append(r)
    ordered = sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    by_purpose = []
    for (replaces, algorithm), rs in ordered:
        by_purpose.append({"replaces_purpose": replaces, "algorithm": algorithm,
                           "action": min((r["action"] for r in rs), key=ACTIONS.index),
                           "findings": len(rs)})
    action = min((b["action"] for b in by_purpose), key=ACTIONS.index)
    if len({replaces for (replaces, _alg), _rs in ordered}) == 1:
        # One use of the primitive (maybe with and without a classical weakness):
        # the most urgent recommendation is the headline, the rest stay in by_purpose.
        head = min((r for _key, rs in ordered for r in rs), key=lambda r: ACTIONS.index(r["action"]))
        first = dict(head)
        first["action"] = action
        first["by_purpose"] = by_purpose
        first.pop("summary", None)
        return first
    algorithms, standards, alternatives = [], [], []
    for (replaces, algorithm), rs in ordered:
        algorithms.append("%s [%s]" % (algorithm, replaces))
        for std in rs[0]["standard"].split(" / "):
            if std not in standards:
                standards.append(std)
        for alt in rs[0]["alternatives"]:
            if alt not in alternatives:
                alternatives.append(alt)
    return {"algorithm": "; ".join(algorithms), "standard": " / ".join(standards),
            "rationale": "This entry covers several uses of the same primitive. Each use gets "
                         "its own replacement (see by_purpose): a signature never gets ML-KEM "
                         "and a key exchange never gets ML-DSA.",
            "replaces_purpose": "mixed", "action": action, "alternatives": alternatives,
            "by_purpose": by_purpose}
