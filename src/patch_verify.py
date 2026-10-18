"""
patch_verify.py - equivalence harness and paired benchmark for the Python patches (Solo plan, Day 19).

What "verified" means here (and what it does not):

  A patch is verified when
    1. the patched file compiles,
    2. the patch changes exactly one line plus its import lines (nothing else in the file), and
    3. the round-trip test of its TEMPLATE passes: a small realistic snippet is patched with the
       same template and RUN in a subprocess (with a timeout) next to the helper file the patch adds:
           encrypt -> decrypt gives the data back          (RSA encrypt/decrypt -> ML-KEM + AES-GCM)
           sign -> verify is True, tampered data/signature is False   (-> ML-DSA)
           both sides of a key agreement derive the same secret       (-> ML-KEM)
           the new AES key is 32 bytes and still encrypts/decrypts
           the new digest equals SHA-256
  It does NOT run the developer's own program (the harness cannot know how to call it).

Paired benchmark: every case is a (before, after) pair. The BEFORE snippet is run first with a
driver that proves the original code works; the AFTER snippet is the patched code run with a driver
for the new primitive. A case passes only when both runs pass. Pass-rate = passed / cases run.

    python src/patch_verify.py                 # run the benchmark, exit 1 below 90%
    python src/patch_verify.py --json out.json --timeout 60
"""
import ast
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import patcher  # noqa: E402

TARGET_PASS_RATE = 0.90
DEFAULT_TIMEOUT = 60


@dataclass
class Case:
    name: str
    primitive: str
    purpose: str
    marker: str                 # text that identifies the line to patch (first line containing it)
    source: str                 # the BEFORE snippet (module m.py)
    before_driver: str          # proves the original works
    after_driver: str           # proves the patched code works (run next to the helper file)
    flags: tuple = ()
    requires: tuple = ()        # importable modules the case needs, e.g. ("Crypto",)

    def line(self):
        for i, text in enumerate(self.source.split("\n"), start=1):
            if self.marker in text:
                return i
        raise ValueError("marker %r not found in case %s" % (self.marker, self.name))

    def finding(self):
        return {"project": "bench", "file": "m.py", "line": self.line(), "language": "python",
                "primitive": self.primitive, "usage_purpose": self.purpose, "pattern_id": "bench",
                "confidence": "high", "key_size": None, "key_size_source": "unknown",
                "snippet": "", "flags": list(self.flags)}


@dataclass
class CaseResult:
    name: str
    primitive: str
    purpose: str
    template: str = ""
    status: str = "error"       # pass | fail | skipped | error
    before_ok: bool = False
    after_ok: bool = False
    seconds: float = 0.0
    detail: str = ""

    def to_dict(self):
        return dict(self.__dict__)


# ---------------------------------------------------------------------------
# running code in a subprocess
# ---------------------------------------------------------------------------
def run_in_tree(files, code, timeout=DEFAULT_TIMEOUT):
    """Write `files` {relative path: text} into a fresh temp folder and run `code` there.

    Returns (ok, output). A timeout counts as a failure. The folder is deleted afterwards.
    """
    with tempfile.TemporaryDirectory(prefix="pqc_verify_") as folder:
        for rel, text in files.items():
            path = os.path.join(folder, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        try:
            run = subprocess.run([sys.executable, "-c", code], cwd=folder, capture_output=True, text=True,
                                 timeout=timeout, env=env)
        except subprocess.TimeoutExpired:
            return False, "timeout after %s s" % timeout
        out = (run.stdout + run.stderr).strip()
        return run.returncode == 0, out[-600:]


def _missing(requires):
    return [m for m in requires if importlib.util.find_spec(m) is None]


def run_case(case, timeout=DEFAULT_TIMEOUT):
    """Run one paired case. Never raises."""
    res = CaseResult(case.name, case.primitive, case.purpose)
    t0 = time.time()
    try:
        miss = _missing(case.requires)
        if miss:
            res.status, res.detail = "skipped", "needs " + ", ".join(miss)
            return res
        patch = patcher.generate_patch(case.finding(), case.source)
        res.template = patch.template
        if patch.status != "generated":
            res.status, res.detail = "fail", "no patch generated: " + " ".join(patch.notes)
            return res
        res.before_ok, before_out = run_in_tree({"m.py": case.source}, case.before_driver, timeout)
        files = {"m.py": patch.new_source}
        files.update(patch.added_files)
        res.after_ok, after_out = run_in_tree(files, case.after_driver, timeout)
        res.status = "pass" if res.before_ok and res.after_ok else "fail"
        if res.status == "fail":
            res.detail = ("BEFORE failed: " + before_out) if not res.before_ok else ("AFTER failed: " + after_out)
    except Exception as exc:                           # a harness bug must not stop the benchmark
        res.status, res.detail = "error", "%s: %s" % (type(exc).__name__, exc)
    finally:
        res.seconds = round(time.time() - t0, 2)
    return res


def run_benchmark(cases=None, timeout=DEFAULT_TIMEOUT, workers=4):
    """Run every case (in parallel) and return the results in case order."""
    cases = list(CASES if cases is None else cases)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(lambda c: run_case(c, timeout), cases))


def summarize(results):
    ran = [r for r in results if r.status != "skipped"]
    passed = [r for r in ran if r.status == "pass"]
    by_kind = {}
    for r in ran:
        key = "%s %s" % (r.primitive, r.purpose)
        done, total = by_kind.get(key, (0, 0))
        by_kind[key] = (done + (r.status == "pass"), total + 1)
    return {"cases": len(results), "ran": len(ran), "skipped": len(results) - len(ran),
            "passed": len(passed), "pass_rate": (len(passed) / len(ran)) if ran else 0.0,
            "by_kind": by_kind}


# ---------------------------------------------------------------------------
# verifying a real patch
# ---------------------------------------------------------------------------
_CACHE = {}


def _case_for(patch):
    for case in CASES:
        if case.purpose == patch.purpose:
            try:
                tmpl = patcher.generate_patch(case.finding(), case.source).template
            except Exception:
                continue
            if tmpl == patch.template:
                return case
    return None


def _syntax_ok(source):
    try:
        ast.parse(source)
        return True
    except SyntaxError:
        return False


def _minimal_change(patch):
    """The main-file part of the diff removes one line and adds that line plus the imports."""
    block, started = [], False
    for line in patch.diff.split("\n"):
        if line.startswith("--- a/"):
            started = True
            continue
        if line.startswith("--- /dev/null"):
            break
        if started:
            block.append(line)
    removed = sum(1 for l in block if l.startswith("-") and not l.startswith("---"))
    added = sum(1 for l in block if l.startswith("+") and not l.startswith("+++"))
    return removed == 1 and added == 1 + len(patch.imports)


def verify_patch(patch, timeout=DEFAULT_TIMEOUT):
    """Run the checks described in the module docstring and set patch.verified / patch.verification."""
    if patch.status != "generated":
        return patch
    syntax, minimal = _syntax_ok(patch.new_source), _minimal_change(patch)
    case = _case_for(patch)
    info = {"method": "template round-trip", "syntax": syntax, "minimal_change": minimal,
            "case": case.name if case else None, "roundtrip": None, "detail": ""}
    if case is None:
        info["detail"] = "no round-trip test exists for template %r (%s)" % (patch.template, patch.purpose)
    else:
        if case.name not in _CACHE:
            _CACHE[case.name] = run_case(case, timeout)
        res = _CACHE[case.name]
        info["roundtrip"] = {"pass": True, "fail": False}.get(res.status)
        info["detail"] = res.detail
    patch.verified = bool(syntax and minimal and info["roundtrip"])
    patch.verification = info
    return patch


def verify_patches(patches, timeout=DEFAULT_TIMEOUT):
    for p in patches:
        verify_patch(p, timeout)
    return patches


# ---------------------------------------------------------------------------
# the paired snippets
# ---------------------------------------------------------------------------
TOY = "P = 2**61 - 1\nQ = 2**89 - 1\nN = P * Q\nE = 65537\nD = pow(E, -1, (P - 1) * (Q - 1))\n"
KEM = "import pqc_hybrid\nek, dk = pqc_hybrid.generate_keypair()\n"
DSA = "import pqc_sign\npk, sk = pqc_sign.generate_signing_keypair()\n"
OAEP = ("padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)")
PSS = "padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)"
AES_RT = ("import os\nn = os.urandom(12)\n"
          "assert m.aead.decrypt(n, m.aead.encrypt(n, b'x', None), None) == b'x'\n")


def _kem_sides(call):
    """After-driver for key agreement written as m.agree(...)."""
    return (KEM + "import m\nshared, kem_ct = m.agree(None, ek)\nassert len(shared) == 32 and len(kem_ct) == 1088\n"
            "assert pqc_hybrid.kem_decapsulate(dk, kem_ct) == shared\nprint('OK')\n")


CASES = [
    # ---- RSA encrypt / decrypt (textbook) -> ML-KEM-768 + AES-256-GCM ----------------------------
    Case("textbook_encrypt_return", "RSA", "encrypt", "return pow(m, e, n)",
         "def encrypt(m, e, n):\n    return pow(m, e, n)\n",
         TOY + "import m\nc = m.encrypt(123456789, E, N)\nassert pow(c, D, N) == 123456789\n",
         KEM + "import m\nc = m.encrypt(123456789, ek, None)\nassert isinstance(c, bytes)\n"
               "assert pqc_hybrid.kem_decrypt_int(dk, c) == 123456789\nprint('OK')\n"),
    Case("textbook_encrypt_assign", "RSA", "encrypt", "c = pow(m, e, n)",
         "def encrypt(m, e, n):\n    c = pow(m, e, n)\n    return c\n",
         TOY + "import m\nassert pow(m.encrypt(42, E, N), D, N) == 42\n",
         KEM + "import m\nassert pqc_hybrid.kem_decrypt_int(dk, m.encrypt(42, ek, None)) == 42\n"),
    Case("textbook_encrypt_tuple_key", "RSA", "encrypt", "pub[0]",
         "def enc(msg, pub):\n    return pow(int.from_bytes(msg, 'big'), pub[0], pub[1])\n",
         TOY + "import m\nc = m.enc(b'hi', (E, N))\nassert pow(c, D, N) == int.from_bytes(b'hi', 'big')\n",
         KEM + "import m\nc = m.enc(b'hi', (ek, None))\nassert pqc_hybrid.kem_decrypt_int(dk, c) == int.from_bytes(b'hi', 'big')\n"),
    Case("textbook_decrypt_return", "RSA", "decrypt", "return pow(c, d, n)",
         "def decrypt(c, d, n):\n    return pow(c, d, n)\n",
         TOY + "import m\nassert m.decrypt(pow(123456789, E, N), D, N) == 123456789\n",
         KEM + "import m\nc = pqc_hybrid.kem_encrypt_int(ek, 123456789)\nassert m.decrypt(c, dk, None) == 123456789\n"),
    Case("textbook_decrypt_starstar", "RSA", "decrypt", "** d",
         "def decrypt(c, d, n):\n    return (c ** d) % n\n",
         "import m\nassert m.decrypt(pow(65, 17, 3233), 2753, 3233) == 65\n",
         KEM + "import m\nassert m.decrypt(pqc_hybrid.kem_encrypt_int(ek, 65), dk, None) == 65\n"),
    # ---- RSA encrypt / decrypt (libraries) --------------------------------------------------------
    Case("pycryptodome_encrypt", "RSA", "encrypt", ".encrypt(",
         "from Crypto.Cipher import PKCS1_OAEP\n\n\ndef enc(key, data):\n    return PKCS1_OAEP.new(key).encrypt(data)\n",
         "import m\nfrom Crypto.PublicKey import RSA\nk = RSA.generate(1024)\nfrom Crypto.Cipher import PKCS1_OAEP\n"
         "assert PKCS1_OAEP.new(k).decrypt(m.enc(k.publickey(), b'hello')) == b'hello'\n",
         KEM + "import m\nassert pqc_hybrid.kem_decrypt(dk, m.enc(ek, b'hello')) == b'hello'\n", requires=("Crypto",)),
    Case("pycryptodome_decrypt", "RSA", "decrypt", ".decrypt(",
         "from Crypto.Cipher import PKCS1_OAEP\n\n\ndef dec(key, blob):\n    return PKCS1_OAEP.new(key).decrypt(blob)\n",
         "import m\nfrom Crypto.PublicKey import RSA\nk = RSA.generate(1024)\nfrom Crypto.Cipher import PKCS1_OAEP\n"
         "assert m.dec(k, PKCS1_OAEP.new(k.publickey()).encrypt(b'hello')) == b'hello'\n",
         KEM + "import m\nassert m.dec(dk, pqc_hybrid.kem_encrypt(ek, b'hello')) == b'hello'\n", requires=("Crypto",)),
    Case("cryptography_oaep_encrypt", "RSA", "encrypt", "public_key.encrypt",
         "from cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import padding\n\n\n"
         "def enc(public_key, msg):\n    return public_key.encrypt(msg, %s)\n" % OAEP,
         "import m\nfrom cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import padding, rsa\n"
         "k = rsa.generate_private_key(65537, 2048)\nc = m.enc(k.public_key(), b'hello')\n"
         "assert k.decrypt(c, %s) == b'hello'\n" % OAEP,
         KEM + "import m\nassert pqc_hybrid.kem_decrypt(dk, m.enc(ek, b'hello')) == b'hello'\n"),
    Case("cryptography_oaep_decrypt", "RSA", "decrypt", "private_key.decrypt",
         "from cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import padding\n\n\n"
         "def dec(private_key, blob):\n    return private_key.decrypt(blob, %s)\n" % OAEP,
         "import m\nfrom cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import padding, rsa\n"
         "k = rsa.generate_private_key(65537, 2048)\nc = k.public_key().encrypt(b'hello', %s)\n"
         "assert m.dec(k, c) == b'hello'\n" % OAEP,
         KEM + "import m\nassert m.dec(dk, pqc_hybrid.kem_encrypt(ek, b'hello')) == b'hello'\n"),
    # ---- signatures -> ML-DSA-65 --------------------------------------------------------------------
    Case("textbook_sign", "RSA", "sign", "return pow(digest, d, n)",
         "def sign(digest, d, n):\n    return pow(digest, d, n)\n",
         TOY + "import m\nassert pow(m.sign(123456, D, N), E, N) == 123456\n",
         DSA + "import m\nsig = m.sign(123456, sk, None)\nassert pqc_sign.dsa_verify_int(pk, 123456, sig)\n"
               "assert not pqc_sign.dsa_verify_int(pk, 123457, sig)\n"
               "assert not pqc_sign.dsa_verify_int(pk, 123456, sig[:-1] + bytes([sig[-1] ^ 1]))\n"),
    Case("ecdsa_sign", "ECC", "sign", "key.sign",
         "from cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import ec\n\n\n"
         "def sign(key, data):\n    return key.sign(data, ec.ECDSA(hashes.SHA256()))\n",
         "import m\nfrom cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import ec\n"
         "k = ec.generate_private_key(ec.SECP256R1())\nk.public_key().verify(m.sign(k, b'hello'), b'hello', ec.ECDSA(hashes.SHA256()))\n",
         DSA + "import m\nsig = m.sign(sk, b'hello')\nassert pqc_sign.dsa_verify(pk, b'hello', sig)\n"
               "assert not pqc_sign.dsa_verify(pk, b'hellO', sig)\n"
               "assert not pqc_sign.dsa_verify(pk, b'hello', sig[:-1] + bytes([sig[-1] ^ 1]))\n"),
    Case("ecdsa_verify", "ECC", "verify", "pub.verify",
         "from cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import ec\n\n\n"
         "def check(pub, sig, data):\n    pub.verify(sig, data, ec.ECDSA(hashes.SHA256()))\n",
         "import m\nfrom cryptography.exceptions import InvalidSignature\nfrom cryptography.hazmat.primitives import hashes\n"
         "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.generate_private_key(ec.SECP256R1())\n"
         "sig = k.sign(b'hello', ec.ECDSA(hashes.SHA256()))\nm.check(k.public_key(), sig, b'hello')\n"
         "try:\n    m.check(k.public_key(), sig, b'hellO')\nexcept InvalidSignature:\n    pass\nelse:\n    raise SystemExit('accepted')\n",
         DSA + "import m\nfrom cryptography.exceptions import InvalidSignature\nsig = pqc_sign.dsa_sign(sk, b'hello')\n"
               "m.check(pk, sig, b'hello')\nfor bad in (b'hellO',):\n    try:\n        m.check(pk, sig, bad)\n"
               "    except InvalidSignature:\n        pass\n    else:\n        raise SystemExit('accepted')\n"
               "try:\n    m.check(pk, sig[:-1] + bytes([sig[-1] ^ 1]), b'hello')\nexcept InvalidSignature:\n    pass\n"
               "else:\n    raise SystemExit('accepted tampered signature')\n"),
    Case("rsa_pss_sign", "RSA", "sign", "key.sign",
         "from cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import padding\n\n\n"
         "def sign(key, data):\n    return key.sign(data, %s, hashes.SHA256())\n" % PSS,
         "import m\nfrom cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import padding, rsa\n"
         "k = rsa.generate_private_key(65537, 2048)\nk.public_key().verify(m.sign(k, b'hello'), b'hello', %s, hashes.SHA256())\n" % PSS,
         DSA + "import m\nsig = m.sign(sk, b'hello')\nassert pqc_sign.dsa_verify(pk, b'hello', sig) and not pqc_sign.dsa_verify(pk, b'hellO', sig)\n"),
    Case("rsa_pss_verify", "RSA", "verify", "pub.verify",
         "from cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import padding\n\n\n"
         "def check(pub, sig, data):\n    pub.verify(sig, data, %s, hashes.SHA256())\n" % PSS,
         "import m\nfrom cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import padding, rsa\n"
         "k = rsa.generate_private_key(65537, 2048)\nsig = k.sign(b'hello', %s, hashes.SHA256())\nm.check(k.public_key(), sig, b'hello')\n" % PSS,
         DSA + "import m\nfrom cryptography.exceptions import InvalidSignature\nsig = pqc_sign.dsa_sign(sk, b'hello')\nm.check(pk, sig, b'hello')\n"
               "try:\n    m.check(pk, sig, b'other')\nexcept InvalidSignature:\n    pass\nelse:\n    raise SystemExit('accepted')\n"),
    # ---- key agreement -> ML-KEM-768 -------------------------------------------------------------------
    Case("ecdh_return", "ECC", "key-agreement", "key.exchange",
         "from cryptography.hazmat.primitives.asymmetric import ec\n\n\ndef agree(key, peer_pub):\n    return key.exchange(ec.ECDH(), peer_pub)\n",
         "import m\nfrom cryptography.hazmat.primitives.asymmetric import ec\na = ec.generate_private_key(ec.SECP256R1())\n"
         "b = ec.generate_private_key(ec.SECP256R1())\nassert m.agree(a, b.public_key()) == m.agree(b, a.public_key())\n",
         _kem_sides("agree")),
    Case("ecdh_module_assign", "ECC", "key-agreement", "shared = key.exchange",
         "from cryptography.hazmat.primitives.asymmetric import ec\nfrom setup_keys import key, peer_pub\n\n"
         "shared = key.exchange(ec.ECDH(), peer_pub)\n",
         "import sys, types\nfrom cryptography.hazmat.primitives.asymmetric import ec\na = ec.generate_private_key(ec.SECP256R1())\n"
         "b = ec.generate_private_key(ec.SECP256R1())\ns = types.ModuleType('setup_keys')\ns.key, s.peer_pub = a, b.public_key()\n"
         "sys.modules['setup_keys'] = s\nimport m\nassert m.shared == b.exchange(ec.ECDH(), a.public_key())\n",
         "import sys, types\n" + KEM + "s = types.ModuleType('setup_keys')\ns.key, s.peer_pub = None, ek\nsys.modules['setup_keys'] = s\n"
         "import m\nassert len(m.shared) == 32\nassert pqc_hybrid.kem_decapsulate(dk, m.kem_ct) == m.shared\n"),
    Case("x25519_return", "ECC", "key-agreement", "key.exchange",
         "def agree(key, peer):\n    return key.exchange(peer)\n",
         "import m\nfrom cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\na = X25519PrivateKey.generate()\n"
         "b = X25519PrivateKey.generate()\nassert m.agree(a, b.public_key()) == m.agree(b, a.public_key())\n",
         _kem_sides("agree")),
    # ---- AES-128 -> AES-256 -----------------------------------------------------------------------------
    Case("aes_urandom", "AES", "encrypt", "AESGCM(key)",
         "import os\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\nkey = os.urandom(16)\naead = AESGCM(key)\n",
         "import m\nassert len(m.key) == 16\n" + AES_RT, "import m\nassert len(m.key) == 32\n" + AES_RT),
    Case("aes_token_bytes", "AES", "encrypt", "AESGCM(key)",
         "import secrets\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\nkey = secrets.token_bytes(16)\naead = AESGCM(key)\n",
         "import m\nassert len(m.key) == 16\n" + AES_RT, "import m\nassert len(m.key) == 32\n" + AES_RT),
    Case("aes_get_random_bytes", "AES", "encrypt", "AESGCM(key)",
         "import os\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\n\n\ndef get_random_bytes(n):\n    return os.urandom(n)\n\n\n"
         "key = get_random_bytes(16)\naead = AESGCM(key)\n",
         "import m\nassert len(m.key) == 16\n" + AES_RT, "import m\nassert len(m.key) == 32\n" + AES_RT),
    Case("aes_generate_key", "AES", "encrypt", "AESGCM(key)",
         "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nkey = AESGCM.generate_key(bit_length=128)\naead = AESGCM(key)\n",
         "import m\nassert len(m.key) == 16\n" + AES_RT, "import m\nassert len(m.key) == 32\n" + AES_RT),
    # ---- SHA-1 / MD5 -> SHA-256 ---------------------------------------------------------------------------
    Case("hash_md5", "SHA", "hash", "hashlib.md5",
         "import hashlib\n\n\ndef digest(data):\n    return hashlib.md5(data).hexdigest()\n",
         "import m, hashlib\nassert m.digest(b'x') == hashlib.md5(b'x').hexdigest() and len(m.digest(b'x')) == 32\n",
         "import m, hashlib\nassert m.digest(b'x') == hashlib.sha256(b'x').hexdigest() and len(m.digest(b'x')) == 64\n", flags=("WEAK_HASH",)),
    Case("hash_sha1", "SHA", "hash", "hashlib.sha1",
         "import hashlib\n\n\ndef digest(data):\n    return hashlib.sha1(data).hexdigest()\n",
         "import m, hashlib\nassert m.digest(b'x') == hashlib.sha1(b'x').hexdigest() and len(m.digest(b'x')) == 40\n",
         "import m, hashlib\nassert m.digest(b'x') == hashlib.sha256(b'x').hexdigest() and len(m.digest(b'x')) == 64\n", flags=("WEAK_HASH",)),
    Case("hash_new_md5", "SHA", "hash", "hashlib.new",
         "import hashlib\n\n\ndef digest(data):\n    return hashlib.new('md5', data).hexdigest()\n",
         "import m, hashlib\nassert m.digest(b'x') == hashlib.md5(b'x').hexdigest()\n",
         "import m, hashlib\nassert m.digest(b'x') == hashlib.sha256(b'x').hexdigest()\n", flags=("WEAK_HASH",)),
    Case("hash_crypto_md5", "SHA", "hash", "MD5.new(",
         "from Crypto.Hash import MD5\n\n\ndef digest(data):\n    return MD5.new(data).hexdigest()\n",
         "import m, hashlib\nassert m.digest(b'x') == hashlib.md5(b'x').hexdigest()\n",
         "import m, hashlib\nassert m.digest(b'x') == hashlib.sha256(b'x').hexdigest()\n", flags=("WEAK_HASH",), requires=("Crypto",)),
    Case("hash_crypto_sha1", "SHA", "hash", "SHA1.new(",
         "from Crypto.Hash import SHA1\n\n\ndef digest(data):\n    return SHA1.new(data).hexdigest()\n",
         "import m, hashlib\nassert m.digest(b'x') == hashlib.sha1(b'x').hexdigest()\n",
         "import m, hashlib\nassert m.digest(b'x') == hashlib.sha256(b'x').hexdigest()\n", flags=("WEAK_HASH",), requires=("Crypto",)),
]


def render(results):
    lines = ["%-28s %-6s %-14s %-12s %-7s %s" % ("case", "prim", "purpose", "template", "status", "sec")]
    for r in results:
        lines.append("%-28s %-6s %-14s %-12s %-7s %s%s" % (r.name, r.primitive, r.purpose, r.template, r.status.upper(),
                                                         r.seconds, ("  " + r.detail[:100]) if r.detail and r.status != "pass" else ""))
    s = summarize(results)
    lines.append("")
    for kind, (done, total) in sorted(s["by_kind"].items()):
        lines.append("  %-22s %d/%d" % (kind, done, total))
    lines.append("PASS-RATE %d/%d = %.1f%%  (target >= %d%%; %d skipped)" % (
        s["passed"], s["ran"], 100 * s["pass_rate"], 100 * TARGET_PASS_RATE, s["skipped"]))
    return "\n".join(lines)


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    out_json = args[args.index("--json") + 1] if "--json" in args else None
    timeout = int(args[args.index("--timeout") + 1]) if "--timeout" in args else DEFAULT_TIMEOUT
    results = run_benchmark(timeout=timeout)
    print(render(results))
    if out_json:
        with open(out_json, "w", encoding="utf-8") as fh:
            json.dump({"summary": {k: v for k, v in summarize(results).items() if k != "by_kind"},
                       "results": [r.to_dict() for r in results]}, fh, indent=2)
    return 0 if summarize(results)["pass_rate"] >= TARGET_PASS_RATE else 1


if __name__ == "__main__":
    sys.exit(main())
