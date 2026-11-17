"""stego_analyzer/keyless.py - read tiny textbook-RSA ciphertext hidden in an image when the public key (e, n) is NOT known.

    recover(blocks, width_hex, ...)  -> dict   (status, message, candidates, notes)
    recover_hex(hex_text, ...)       -> dict   (tries every block width that divides the text)

Why this works only for this project's toy keys: the image project encrypts every character on its own with textbook RSA, so the
same character always gives the same block. With a modulus of 16 bits or less the number of possible public keys is small enough
to try them all and keep the ones whose decryption is readable text. Nothing here is quantum: it is an ordinary search, and the
result says so. If a toy modulus (up to the simulator limit) is found, an optional Shor run can confirm the key (see shor=).

What it does NOT do: read ML-KEM, AES or real-size RSA (nobody can without the key), or any modulus above 16 bits.

Layouts understood (they are the project's own):
  A  one character per block, modulus above 127           (width 2 for n < 256, width 4 for n < 65536)
  B  two base-n digits per character, modulus below 128   (the toy keys N = 15, 21, 33, 35, ...)
"""
from __future__ import annotations

import math
import re
import string
import time

import numpy as np

MAX_BITS = 16
PRINTABLE = np.arange(32, 127, dtype=np.int64)
COMMON_E = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 65537]
E_SCAN_LIMIT = 257            # after the common exponents, every odd e up to this value is tried (within the time budget)
LABEL = "classical key search on tiny moduli (NOT a quantum result)"
MIN_MEAN_LOGP = -5.6          # a candidate text must look at least this much like English to be listed
CLEAR_MARGIN = 0.3            # the best text must beat the next different text by this much to be called "recovered"
CLEAR_LOGP = -5.0
MIN_CLEAR_CHARS = 4           # shorter texts are always a guess
LONG_CHARS = 25               # from this length the English-likeness alone is enough
MIN_WORD_SHARE = 0.3          # below LONG_CHARS the text must contain common whole words (at least this share of its characters)

# letters per English text, space included; capitals count 0.3 of their lower-case frequency
_FREQ = {" ": .18, "e": .102, "t": .075, "a": .065, "o": .062, "i": .057, "n": .057, "s": .053, "h": .05, "r": .049, "d": .035,
         "l": .033, "u": .023, "c": .022, "m": .02, "w": .019, "f": .018, "g": .016, "y": .016, "p": .015, "b": .012, "v": .008,
         "k": .006, "j": .001, "x": .001, "q": .0007, "z": .0006}
_LOGP = np.full(128, np.log(0.0003))
for _c in string.digits:
    _LOGP[ord(_c)] = np.log(0.008)
for _c in ".,'!?-:;":
    _LOGP[ord(_c)] = np.log(0.004)
for _c, _p in _FREQ.items():
    _LOGP[ord(_c)] = np.log(_p)
    if _c.isalpha():
        _LOGP[ord(_c.upper())] = np.log(_p * 0.3)


# a small word list: whole common words (and words this project's messages use) earn a bonus, which settles short messages
_WORDS = set("""a i am an as at be by do go he hi if in is it me my no of ok on or so to up us we yes the and are but can did for
get had has her him his how its let not now one our out she see the too two use was who why you all any day end her new old run say
set way hello world test text data code message secret password key hidden image stego quantum shor attack dawn noon meet mat
under this that with from have will your what when where which there their about after again before cipher crypto rsa pqc
send safe code word note hide find read write open close start stop good best love help please thanks""".split())


def text_score(text: str) -> float:
    """Mean log-probability of the characters under a crude English model, plus a bonus for the share of the text that is made of
    common whole words. Higher is more like English; random printable text scores about -7 to -8, English about -3 (-4 in capitals)."""
    if not text:
        return -99.0
    base = float(np.mean([_LOGP[ord(c)] for c in text]))
    return base + 1.5 * word_share(text) - 2.0 * odd_case_share(text)


def odd_case_share(text: str) -> float:
    """Share of the letters that sit in a word with an unnatural case mix. Natural words are all lower case, ALL CAPITALS or
    Capitalised; a run like 'WEEUUWrrhhWXXpp' is not."""
    letters = sum(c.isalpha() for c in text)
    if not letters:
        return 0.0
    odd = 0
    for run in re.findall(r"[A-Za-z]+", text):
        if not (run.islower() or run.isupper() or (run[0].isupper() and run[1:].islower())):
            odd += len(run)
    return odd / letters


def word_share(text: str) -> float:
    """Share of the characters that belong to common whole words (0 to 1)."""
    if not text:
        return 0.0
    words = [w for w in re.split(r"[^A-Za-z]+", text.lower()) if w]
    return sum(len(w) for w in words if w in _WORDS) / len(text)


def _printable(values) -> bool:
    return all(32 <= v <= 126 or v in (9, 10, 13) for v in values)


def _semiprimes(low: int, high: int):
    """Odd n = p * q with distinct odd primes p < q and low < n <= high, as (n, p, q)."""
    spf = list(range(high + 1))
    for i in range(2, int(high ** 0.5) + 1):
        if spf[i] == i:
            for j in range(i * i, high + 1, i):
                if spf[j] == j:
                    spf[j] = i
    out = []
    for n in range(max(low + 1, 15), high + 1):
        if n % 2 == 0:
            continue
        p = spf[n]
        q = n // p
        if p < q and p > 2 and spf[q] == q:
            out.append((n, p, q))
    return out


def _decode(values, n):
    """Text from decrypted values, or None if they are not readable. Layout A (n above 127) or B (n below 128)."""
    if n >= 128:
        return "".join(chr(v) for v in values) if _printable(values) else None
    if len(values) % 2 or any(v >= n for v in values):
        return None
    codes = [values[i] * n + values[i + 1] for i in range(0, len(values), 2)]
    return "".join(chr(c) for c in codes) if _printable(codes) else None


def _candidate(text, n, p, q, d, e=None, layout=None):
    phi = (p - 1) * (q - 1)
    return {"message": text, "n": n, "p": p, "q": q, "d": d, "e": e if e is not None else pow(d, -1, phi),
            "e_known": e is not None, "layout": layout or ("A, one character per block" if n >= 128 else "B, two base-%d digits per character" % n),
            "score": text_score(text)}


def _search_width2(blocks):
    found = []
    for n, p, q in _semiprimes(max(blocks), 255):
        phi = (p - 1) * (q - 1)
        for d in range(2, phi):
            if math.gcd(d, phi) != 1:
                continue
            text = _decode([pow(c, d, n) for c in blocks], n)
            if text is not None:
                found.append(_candidate(text, n, p, q, d))
    return found


def _modpow(m, e, n):
    result = np.ones((m.shape[0], n.shape[1]), dtype=np.int64)
    base = m % n
    while e:
        if e & 1:
            result = (result * base) % n
        base = (base * base) % n
        e >>= 1
    return result


def _search_width4(blocks, deadline, notes):
    cands = _semiprimes(max(max(blocks), 255), 65535)
    ns = np.array([c[0] for c in cands], dtype=np.int64)[None, :]
    index = {c[0]: c for c in cands}
    distinct = sorted(set(blocks), key=lambda b: -blocks.count(b))
    exps = COMMON_E + [e for e in range(3, E_SCAN_LIMIT + 1, 2) if e not in COMMON_E]
    found, last = [], None
    for e in exps:
        if time.monotonic() > deadline:
            notes.append("Time budget used up after exponent e = %s; larger exponents were not tried." % last)
            break
        last = e
        image = _modpow(PRINTABLE[:, None], e, ns)
        keep = (image == distinct[0]).any(axis=0)
        sub, subimg = ns[:, keep], image[:, keep]
        for c in distinct[1:]:
            ok = (subimg == c).any(axis=0)
            sub, subimg = sub[:, ok], subimg[:, ok]
            if not sub.shape[1]:
                break
        for n in sub[0]:
            n, p, q = index[int(n)]
            phi = (p - 1) * (q - 1)
            if math.gcd(e, phi) != 1:
                continue
            d = pow(e, -1, phi)
            text = _decode([pow(c, d, n) for c in blocks], n)
            if text is not None:
                found.append(_candidate(text, n, p, q, d, e=e))
    return found


def recover(blocks, width_hex: int, *, time_budget: float = 30.0, shor=None, toy_limit: int = 0) -> dict:
    """Try to read RSA blocks without the public key.

    blocks     ciphertext blocks as integers
    width_hex  hex characters per block (2 means n below 256, 4 means n below 65536)
    shor       optional callable with the signature of quantum_stage.attack_toy_rsa(n, e, ciphertext); used to confirm the key
               when the best candidate is a toy modulus (n <= toy_limit)
    Returns status ("recovered", "ambiguous", "not_found", "not_applicable"), message, candidates (best first) and notes.
    """
    out = {"status": "not_applicable", "message": None, "candidates": [], "notes": [], "label": LABEL, "blocks": len(blocks),
           "width_hex": width_hex, "quantum_confirmation": None}
    if not blocks:
        out["notes"].append("There are no blocks.")
        return out
    if width_hex not in (2, 4):
        out["notes"].append("Block width %d hex characters means a modulus of more than 16 bits; a key-free search is not possible." % width_hex)
        return out
    if max(blocks) >= 16 ** width_hex:
        out["notes"].append("A block is larger than the width allows.")
        return out
    deadline = time.monotonic() + time_budget
    found = _search_width2(blocks) if width_hex == 2 else _search_width4(blocks, deadline, out["notes"])
    best = {}
    for c in found:                                  # one entry per different text: keep the best-scoring key for it
        if c["score"] >= MIN_MEAN_LOGP and (c["message"] not in best or c["n"] < best[c["message"]]["n"]):
            best[c["message"]] = c
    ranked = sorted(best.values(), key=lambda c: -c["score"])[:10]
    out["candidates"] = ranked
    if not ranked:
        out["status"] = "not_found"
        out["notes"].append("No modulus of at most 16 bits decrypts these blocks to readable text. The data may use a bigger key, "
                            "another cipher, or text that does not look like English.")
        return out
    best_c = ranked[0]
    out["message"] = best_c["message"]
    text = best_c["message"]
    margin_ok = len(ranked) == 1 or (best_c["score"] >= CLEAR_LOGP and best_c["score"] - ranked[1]["score"] >= CLEAR_MARGIN)
    # a message that is very short, or neither long nor made of common words, is only a guess: other texts fit as well
    enough_text = len(text) >= MIN_CLEAR_CHARS and (len(text) >= LONG_CHARS or word_share(text) >= MIN_WORD_SHARE)
    out["status"] = "recovered" if margin_ok and enough_text else "ambiguous"
    if out["status"] == "ambiguous":
        out["notes"].append("This is a best guess: other readable texts fit too (very short messages, or text that is not plain "
                            "English, cannot be settled without the key). The best guess is first.")
    if shor is not None and toy_limit and best_c["n"] <= toy_limit:
        result = shor(best_c["n"], best_c["e"], blocks[0])
        confirmed = (result.get("state") == "broken_toy" and result.get("private_exponent") is not None and
                     pow(blocks[0], result["private_exponent"], best_c["n"]) == pow(blocks[0], best_c["d"], best_c["n"]))
        out["quantum_confirmation"] = {"state": result.get("state"), "confirmed": bool(confirmed), "factors": result.get("factors"),
                                       "label": result.get("label"), "evidence_ids": result.get("evidence_ids")}
    return out


def recover_hex(hex_text: str, **kwargs) -> dict:
    """recover() for a hex payload: tries every block width (2 and 4) that divides the text and returns the best result."""
    hex_text = hex_text.strip()
    results = []
    for width in (2, 4):
        if len(hex_text) % width == 0 and len(hex_text) >= width:
            blocks = [int(hex_text[i:i + width], 16) for i in range(0, len(hex_text), width)]
            results.append(recover(blocks, width, **kwargs))
    if not results:
        return {"status": "not_applicable", "message": None, "candidates": [], "label": LABEL, "blocks": 0, "width_hex": None,
                "notes": ["The hex text does not split into blocks of 2 or 4 characters."], "quantum_confirmation": None}
    order = {"recovered": 0, "ambiguous": 1, "not_found": 2, "not_applicable": 3}
    results.sort(key=lambda r: (order[r["status"]], -(r["candidates"][0]["score"] if r["candidates"] else -99)))
    best = results[0]
    best["notes"] = best["notes"] + ["Block widths tried: %s." % ", ".join(str(r["width_hex"]) for r in results)]
    return best


if __name__ == "__main__":
    import json
    import sys
    if len(sys.argv) != 2:
        raise SystemExit("usage: python -m stego_analyzer.keyless HEXTEXT")
    r = recover_hex(sys.argv[1])
    print(json.dumps({k: r[k] for k in ("status", "message", "notes", "label")}, indent=2))
    for c in r["candidates"][:5]:
        print("  n=%d (%d x %d) d=%d score=%.2f %s: %r" % (c["n"], c["p"], c["q"], c["d"], c["score"], c["layout"], c["message"]))
