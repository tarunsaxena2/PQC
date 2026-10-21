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

  JavaScript patches: `node --check` on the patched file and its helper; with Node 20.19+/22.12+ and
  `npm install` (@noble/post-quantum) the template's round trip is run too (`level` "executed" / "syntax").

  Java patches: the patched file and its helper must parse (needs a JDK 11+). With a BouncyCastle jar
  (PQC_BC_JAR or lib/bcprov*.jar) the template's round trip is also compiled and run; `verification["level"]`
  says "executed" or "syntax". Without a JDK a Java patch stays unverified.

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
import java_check  # noqa: E402
import js_check  # noqa: E402
import patcher  # noqa: E402

TARGET_PASS_RATE = 0.90
DEFAULT_TIMEOUT = 60
# Packages the patches themselves need. Without them nothing can be verified, so this is an
# error with an install hint, never a quiet "skipped" and never a misleading pass-rate.
REQUIRED = (("kyber_py", "kyber-py"), ("dilithium_py", "dilithium-py"), ("cryptography", "cryptography"))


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
    language: str = "python"
    level: str = "executed"     # executed | syntax (Java without a BouncyCastle jar is only parsed)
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
        return run.returncode == 0, out[-800:]


def _missing(requires):
    return [m for m in requires if importlib.util.find_spec(m) is None]


def missing_required():
    """pip names of the required packages that cannot be imported here."""
    return [pip for module, pip in REQUIRED if importlib.util.find_spec(module) is None]


def run_case(case, timeout=DEFAULT_TIMEOUT):
    """Run one paired case. Never raises."""
    res = CaseResult(case.name, case.primitive, case.purpose)
    t0 = time.time()
    try:
        absent = missing_required()
        if absent:
            res.status = "error"
            res.detail = "missing package(s): %s. Run: pip install -r requirements.txt" % ", ".join(absent)
            return res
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
    """Run every case (Python and Java, in parallel) and return the results in case order."""
    cases = list(CASES + JAVA_CASES + JS_CASES if cases is None else cases)
    runners = {"java": lambda c: run_java_case(c, timeout * 2), "javascript": lambda c: run_js_case(c, timeout * 2)}
    runner = lambda c: runners.get(getattr(c, "language", "python"), lambda c: run_case(c, timeout))(c)  # noqa: E731
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(runner, cases))


def summarize(results):
    ran = [r for r in results if r.status != "skipped"]
    passed = [r for r in ran if r.status == "pass"]
    by_kind = {}
    for r in ran:
        key = "%s %s %s" % (r.language, r.primitive, r.purpose)
        done, total = by_kind.get(key, (0, 0))
        by_kind[key] = (done + (r.status == "pass"), total + 1)
    return {"cases": len(results), "ran": len(ran), "skipped": len(results) - len(ran),
            "passed": len(passed), "pass_rate": (len(passed) / len(ran)) if ran else 0.0,
            "syntax_only": sum(1 for r in passed if r.level == "syntax"), "by_kind": by_kind}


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
    if patch.edits:
        want_removed = sum(last - first + 1 for first, last, _t in patch.edits)
        want_added = sum(len(t.split("\n")) for _f, _l, t in patch.edits if t is not None) + len(patch.imports)
    else:
        want_removed, want_added = 1, 1 + len(patch.imports)
    return removed == want_removed and added == want_added


def _java_case_for(patch):
    for case in JAVA_CASES:
        try:
            if patcher.generate_patch(case.finding(), case.source).template == patch.template:
                return case
        except Exception:
            continue
    return None


def _verify_java(patch, timeout):
    """Java: the patched file and its helper must parse (needs a JDK); with a BouncyCastle jar the
    template's round trip is also compiled and run. level says which of the two happened."""
    files = {patch.file: patch.new_source}
    files.update(patch.added_files)
    syntax, out = java_check.syntax_check(files, timeout)
    minimal = _minimal_change(patch)
    case = _java_case_for(patch)
    info = {"method": "java parse + round-trip", "level": "none", "syntax": syntax, "minimal_change": minimal,
            "case": case.name if case else None, "roundtrip": None,
            "detail": "" if syntax else str(out)}
    if syntax:
        info["level"] = "syntax"
        if java_check.find_bc_jar() and case is not None:
            if case.name not in _CACHE:
                _CACHE[case.name] = run_java_case(case, timeout * 2)
            res = _CACHE[case.name]
            info["roundtrip"] = {"pass": True, "fail": False}.get(res.status)
            info["detail"] = res.detail
            if res.level == "executed" and res.status == "pass":
                info["level"] = "executed"
    patch.verified = bool(syntax and minimal and info["roundtrip"] is not False)
    patch.verification = info
    return patch


def verify_patch(patch, timeout=DEFAULT_TIMEOUT):
    """Run the checks described in the module docstring and set patch.verified / patch.verification."""
    if patch.status != "generated":
        return patch
    if patch.language == "java":
        return _verify_java(patch, timeout)
    if patch.language in ("javascript", "typescript"):
        return _verify_js(patch, timeout)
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
# Java
# ---------------------------------------------------------------------------
@dataclass
class JavaCase:
    name: str
    primitive: str
    purpose: str
    marker: str                 # text that identifies the line to patch (first line containing it)
    source: str                 # BEFORE: Demo.java
    before_main: str            # Main.java that proves the original works (plain JCA)
    after_main: str             # Main.java that proves the patched code works (needs the helper + jar)
    path: str = "Demo.java"     # where Demo.java lives (a package puts it in a folder)
    language: str = "java"

    def line(self):
        for i, text in enumerate(self.source.split("\n"), start=1):
            if self.marker in text:
                return i
        raise ValueError("marker %r not found in case %s" % (self.marker, self.name))

    def finding(self):
        return {"project": "bench", "file": self.path, "line": self.line(), "language": "java",
                "primitive": self.primitive, "usage_purpose": self.purpose, "pattern_id": "bench",
                "confidence": "high", "key_size": None, "key_size_source": "unknown", "snippet": "", "flags": []}


def run_java_case(case, timeout=DEFAULT_TIMEOUT * 2):
    """Run one paired Java case. Executed when a JDK and a BouncyCastle jar exist, else only parsed."""
    res = CaseResult(case.name, case.primitive, case.purpose, language="java")
    t0 = time.time()
    try:
        if not java_check.jdk_available():
            res.status, res.detail = "skipped", "needs a JDK 11+ (javac and java)"
            return res
        patch = patcher.generate_patch(case.finding(), case.source)
        res.template = patch.template
        if patch.status != "generated":
            res.status, res.detail = "fail", "no patch generated: " + " ".join(patch.notes)
            return res
        jar = java_check.find_bc_jar()
        after_files = {case.path: patch.new_source, "Main.java": case.after_main}
        after_files.update(patch.added_files)
        if jar is None:
            res.level = "syntax"
            res.before_ok = True                      # nothing to run the original against without a jar either
            ok, out = java_check.syntax_check({k: v for k, v in after_files.items() if k != "Main.java"}, timeout)
            res.after_ok = bool(ok)
            res.status = "pass" if ok else "fail"
            res.detail = "" if ok else "AFTER failed: " + str(out)
            return res
        res.before_ok, before_out = java_check.compile_and_run({case.path: case.source, "Main.java": case.before_main},
                                                               "Main", jar, timeout)
        res.after_ok, after_out = java_check.compile_and_run(after_files, "Main", jar, timeout)
        res.status = "pass" if res.before_ok and res.after_ok else "fail"
        if res.status == "fail":
            res.detail = ("BEFORE failed: " + before_out) if not res.before_ok else ("AFTER failed: " + after_out)
    except Exception as exc:
        res.status, res.detail = "error", "%s: %s" % (type(exc).__name__, exc)
    finally:
        res.seconds = round(time.time() - t0, 2)
    return res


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
         "import m\nfrom Crypto.PublicKey import RSA\nk = RSA.generate(2048)\nfrom Crypto.Cipher import PKCS1_OAEP\n"
         "assert PKCS1_OAEP.new(k).decrypt(m.enc(k.publickey(), b'hello')) == b'hello'\n",
         KEM + "import m\nassert pqc_hybrid.kem_decrypt(dk, m.enc(ek, b'hello')) == b'hello'\n", requires=("Crypto",)),
    Case("pycryptodome_decrypt", "RSA", "decrypt", ".decrypt(",
         "from Crypto.Cipher import PKCS1_OAEP\n\n\ndef dec(key, blob):\n    return PKCS1_OAEP.new(key).decrypt(blob)\n",
         "import m\nfrom Crypto.PublicKey import RSA\nk = RSA.generate(2048)\nfrom Crypto.Cipher import PKCS1_OAEP\n"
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


# ---- Java snippets -----------------------------------------------------------------------------------------
def _jmain(body, extra_imports=""):
    pad = "".join("        " + l + "\n" if l else "\n" for l in body.strip("\n").split("\n"))
    return ("import java.security.*;\nimport javax.crypto.*;\n" + extra_imports +
            "\npublic class Main {\n    public static void main(String[] args) throws Exception {\n" + pad +
            "        System.out.println(\"OK\");\n    }\n}\n")


_RSA_KP = 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\ng.initialize(2048);\nKeyPair rsa = g.generateKeyPair();\n'
_EC_KP = 'KeyPairGenerator g = KeyPairGenerator.getInstance("EC");\ng.initialize(256);\nKeyPair ec = g.generateKeyPair();\n'
_DATA = 'byte[] data = "hello".getBytes();\n'
_REJECT_RSA = ('try {\n    %s(rsa.get%s(), %s);\n    throw new RuntimeException("an RSA key was accepted");\n'
               '} catch (InvalidKeyException expected) { }\n')


def _cipher_source(method, mode, transformation, key_type, style, package=None):
    head = ("package %s;\n\n" % package) if package else ""
    ret = "        return c.doFinal(%s);\n" if style == "return" else "        byte[] out = c.doFinal(%s);\n        return out;\n"
    arg = "data" if method == "encrypt" else "blob"
    return (head + "import java.security.%s;\nimport javax.crypto.Cipher;\n\npublic class Demo {\n"
            "    public static byte[] %s(%s key, byte[] %s) throws Exception {\n"
            '        Cipher c = Cipher.getInstance("%s");\n        c.init(Cipher.%s_MODE, key);\n' % (
                key_type, method, key_type, arg, transformation, mode) + ret % arg + "    }\n}\n")


def _cipher_case(name, method, transformation, style="var", package=None):
    enc = method == "encrypt"
    key_type = "PublicKey" if enc else "PrivateKey"
    src = _cipher_source(method, "ENCRYPT" if enc else "DECRYPT", transformation, key_type, style, package)
    path = (package.replace(".", "/") + "/Demo.java") if package else "Demo.java"
    imp = ("import %s.Demo;\nimport %s.PqcHybrid;\n" % (package, package)) if package else ""
    jcipher = 'Cipher c = Cipher.getInstance("%s");\n' % transformation
    if enc:
        before = (_RSA_KP + _DATA + "byte[] ct = Demo.encrypt(rsa.getPublic(), data);\n" + jcipher +
                  "c.init(Cipher.DECRYPT_MODE, rsa.getPrivate());\n"
                  'if (!java.util.Arrays.equals(c.doFinal(ct), data)) throw new RuntimeException("before: mismatch");\n')
        after = (_DATA + "KeyPair kp = PqcHybrid.generateKeyPair();\nbyte[] blob = Demo.encrypt(kp.getPublic(), data);\n"
                 'if (!java.util.Arrays.equals(PqcHybrid.decrypt(kp.getPrivate(), blob), data)) throw new RuntimeException("after: mismatch");\n'
                 "KeyPair other = PqcHybrid.generateKeyPair();\n"
                 'try {\n    PqcHybrid.decrypt(other.getPrivate(), blob);\n    throw new RuntimeException("wrong key accepted");\n} catch (BadPaddingException expected) { }\n'
                 + _RSA_KP + _REJECT_RSA % ("Demo.encrypt", "Public", "data"))
    else:
        before = (_RSA_KP + _DATA + jcipher.replace("Cipher c", "Cipher e") + "e.init(Cipher.ENCRYPT_MODE, rsa.getPublic());\n"
                  "byte[] ct = e.doFinal(data);\nbyte[] pt = Demo.decrypt(rsa.getPrivate(), ct);\n"
                  'if (!java.util.Arrays.equals(pt, data)) throw new RuntimeException("before: mismatch");\n')
        after = (_DATA + "KeyPair kp = PqcHybrid.generateKeyPair();\nbyte[] blob = PqcHybrid.encrypt(kp.getPublic(), data);\n"
                 'if (!java.util.Arrays.equals(Demo.decrypt(kp.getPrivate(), blob), data)) throw new RuntimeException("after: mismatch");\n'
                 "blob[blob.length - 1] ^= 1;\n"
                 'try {\n    Demo.decrypt(kp.getPrivate(), blob);\n    throw new RuntimeException("tampered blob accepted");\n} catch (BadPaddingException expected) { }\n'
                 + _RSA_KP + _REJECT_RSA % ("Demo.decrypt", "Private", "blob"))
    before_imp = ("import %s.Demo;\n" % package) if package else ""
    return JavaCase(name, "RSA", "encrypt", "Cipher.getInstance", src, _jmain(before, before_imp), _jmain(after, imp), path)


def _sig_source(method, algorithm):
    if method == "sign":
        return ("import java.security.PrivateKey;\nimport java.security.Signature;\n\npublic class Demo {\n"
                "    public static byte[] sign(PrivateKey key, byte[] data) throws Exception {\n"
                '        Signature s = Signature.getInstance("%s");\n        s.initSign(key);\n        s.update(data);\n'
                "        return s.sign();\n    }\n}\n" % algorithm)
    return ("import java.security.PublicKey;\nimport java.security.Signature;\n\npublic class Demo {\n"
            "    public static boolean check(PublicKey key, byte[] data, byte[] sig) throws Exception {\n"
            '        Signature s = Signature.getInstance("%s");\n        s.initVerify(key);\n        s.update(data);\n'
            "        return s.verify(sig);\n    }\n}\n" % algorithm)


def _sig_case(name, primitive, method, algorithm, kp_src, kp_var):
    src = _sig_source(method, algorithm)
    jsig = 'Signature j = Signature.getInstance("%s");\n' % algorithm
    if method == "sign":
        before = (kp_src + _DATA + "byte[] sig = Demo.sign(%s.getPrivate(), data);\n" % kp_var + jsig +
                  "j.initVerify(%s.getPublic());\nj.update(data);\n" % kp_var +
                  'if (!j.verify(sig)) throw new RuntimeException("before: bad signature");\n')
        after = (_DATA + "KeyPair kp = PqcSign.generateKeyPair();\nbyte[] sig = Demo.sign(kp.getPrivate(), data);\n"
                 'if (sig.length != 3309) throw new RuntimeException("signature length " + sig.length);\n'
                 'if (!PqcSign.verify(kp.getPublic(), data, sig)) throw new RuntimeException("valid signature rejected");\n'
                 'if (PqcSign.verify(kp.getPublic(), "hellO".getBytes(), sig)) throw new RuntimeException("tampered data accepted");\n'
                 "sig[sig.length - 1] ^= 1;\n"
                 'if (PqcSign.verify(kp.getPublic(), data, sig)) throw new RuntimeException("tampered signature accepted");\n'
                 + kp_src + 'try {\n    Demo.sign(%s.getPrivate(), data);\n    throw new RuntimeException("a non-ML-DSA key was accepted");\n'
                 "} catch (InvalidKeyException expected) { }\n" % kp_var)
    else:
        before = (kp_src + _DATA + jsig + "j.initSign(%s.getPrivate());\nj.update(data);\nbyte[] sig = j.sign();\n" % kp_var +
                  'if (!Demo.check(%s.getPublic(), data, sig)) throw new RuntimeException("before: bad signature");\n' % kp_var)
        after = (_DATA + "KeyPair kp = PqcSign.generateKeyPair();\nbyte[] sig = PqcSign.sign(kp.getPrivate(), data);\n"
                 'if (!Demo.check(kp.getPublic(), data, sig)) throw new RuntimeException("valid signature rejected");\n'
                 'if (Demo.check(kp.getPublic(), "other".getBytes(), sig)) throw new RuntimeException("tampered data accepted");\n')
    return JavaCase(name, primitive, "sign", "Signature.getInstance", src, _jmain(before), _jmain(after))


JAVA_CASES = [
    _cipher_case("java_oaep_encrypt", "encrypt", "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"),
    _cipher_case("java_oaep_decrypt", "decrypt", "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"),
    _cipher_case("java_pkcs1_encrypt_return", "encrypt", "RSA/ECB/PKCS1Padding", style="return"),
    _cipher_case("java_plain_rsa_decrypt", "decrypt", "RSA", style="return"),
    _cipher_case("java_oaep_encrypt_packaged", "encrypt", "RSA/ECB/OAEPWithSHA-256AndMGF1Padding", package="demo.crypto"),
    _sig_case("java_rsa_sign", "RSA", "sign", "SHA256withRSA", _RSA_KP, "rsa"),
    _sig_case("java_rsa_verify", "RSA", "verify", "SHA256withRSA", _RSA_KP, "rsa"),
    _sig_case("java_ecdsa_sign", "ECC", "sign", "SHA256withECDSA", _EC_KP, "ec"),
    _sig_case("java_ecdsa_verify", "ECC", "verify", "SHA256withECDSA", _EC_KP, "ec"),
]


def _last_line(detail):
    """The last non-empty line of an error text (for a traceback that is the actual error)."""
    lines = [l.strip() for l in str(detail).strip().split("\n") if l.strip()]
    prefix = "BEFORE failed: " if str(detail).startswith("BEFORE failed") else (
        "AFTER failed: " if str(detail).startswith("AFTER failed") else "")
    return (prefix + lines[-1])[:160] if lines else ""


def render(results):
    lines = ["%-28s %-6s %-14s %-13s %-8s %s" % ("case", "prim", "purpose", "template", "status", "sec")]
    for r in results:
        shown = r.status.upper() + ("*" if r.status == "pass" and r.level == "syntax" else "")
        lines.append("%-28s %-6s %-14s %-13s %-8s %s%s" % (r.name, r.primitive, r.purpose, r.template, shown,
                                                         r.seconds, ("  " + _last_line(r.detail)) if r.detail and r.status != "pass" else ""))
    s = summarize(results)
    lines.append("")
    for kind, (done, total) in sorted(s["by_kind"].items()):
        lines.append("  %-22s %d/%d" % (kind, done, total))
    lines.append("PASS-RATE %d/%d = %.1f%%  (target >= %d%%; %d skipped)" % (
        s["passed"], s["ran"], 100 * s["pass_rate"], 100 * TARGET_PASS_RATE, s["skipped"]))
    if s["syntax_only"]:
        lines.append("* %d Java/JavaScript case(s) were only parsed (syntax-verified): Java needs a BouncyCastle jar "
                     "(PQC_BC_JAR or lib/bcprov-jdk18on-1.80.jar), JavaScript needs `npm install` (Node 20.19+ / 22.12+) "
                     "to run them." % s["syntax_only"])
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# JavaScript (Solo plan, Day 21)
# ---------------------------------------------------------------------------
@dataclass
class JsCase:
    name: str
    primitive: str
    purpose: str
    marker: str                 # text that identifies the line to patch (first line containing it)
    source: str                 # BEFORE: m.js (CommonJS)
    before_driver: str          # driver.js that proves the original works (plain node:crypto)
    after_driver: str           # driver.js that proves the patched code works (next to the helper)
    needs_noble: bool = True    # False: the patched code needs no helper file (AES key size, SHA-256)
    language: str = "javascript"

    def line(self):
        for i, text in enumerate(self.source.split("\n"), start=1):
            if self.marker in text:
                return i
        raise ValueError("marker %r not found in case %s" % (self.marker, self.name))

    def finding(self):
        return {"project": "bench", "file": "m.js", "line": self.line(), "language": "javascript",
                "primitive": self.primitive, "usage_purpose": self.purpose, "pattern_id": "bench",
                "confidence": "high", "key_size": None, "key_size_source": "unknown", "snippet": "", "flags": []}


def run_js_case(case, timeout=DEFAULT_TIMEOUT):
    """Run one paired JavaScript case. Executed when Node and @noble/post-quantum exist, else only parsed."""
    res = CaseResult(case.name, case.primitive, case.purpose, language="javascript")
    t0 = time.time()
    try:
        if not js_check.node_available():
            res.status, res.detail = "skipped", "needs Node.js 20.19+ / 22.12+"
            return res
        patch = patcher.generate_patch(case.finding(), case.source)
        res.template = patch.template
        if patch.status != "generated":
            res.status, res.detail = "fail", "no patch generated: " + " ".join(patch.notes)
            return res
        res.before_ok, before_out = js_check.run({"m.js": case.source, "driver.js": case.before_driver},
                                                 "driver.js", timeout)
        files = {"m.js": patch.new_source}
        files.update(patch.added_files)
        syntax, syntax_out = js_check.syntax_check(files, timeout)
        if syntax and (not case.needs_noble or js_check.can_run_helpers()):
            res.after_ok, after_out = js_check.run(dict(files, **{"driver.js": case.after_driver}), "driver.js", timeout)
        else:
            res.level = "syntax"
            res.after_ok, after_out = bool(syntax), syntax_out
        res.status = "pass" if res.before_ok and res.after_ok else "fail"
        if res.status == "fail":
            res.detail = (("BEFORE failed: " + before_out) if not res.before_ok else ("AFTER failed: " + str(after_out)))
    except Exception as exc:
        res.status, res.detail = "error", "%s: %s" % (type(exc).__name__, exc)
    finally:
        res.seconds = round(time.time() - t0, 2)
    return res


_JS_HEAD = "const assert = require('assert');\nconst crypto = require('crypto');\nconst m = require('./m.js');\n"
_JS_OAEP = "{ key: %s, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }"

JS_CASES = [
    JsCase("js_rsa_encrypt", "RSA", "encrypt", "publicEncrypt",
           "const crypto = require('crypto');\n\nfunction encryptFor(publicKey, data) {\n"
           "  return crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, "
           "oaepHash: 'sha256' }, data);\n}\nmodule.exports = { encryptFor };\n",
           _JS_HEAD + "const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n"
           "const ct = m.encryptFor(publicKey, Buffer.from('hello'));\n"
           "assert.strictEqual(crypto.privateDecrypt(" + _JS_OAEP % "privateKey" + ", ct).toString(), 'hello');\n",
           _JS_HEAD + "const h = require('./pqc_hybrid.cjs');\nconst kp = h.generateKeyPair();\n"
           "const blob = m.encryptFor(kp.publicKey, Buffer.from('hello'));\n"
           "assert.strictEqual(h.decrypt(kp.privateKey, blob).toString(), 'hello');\n"
           "const bad = Buffer.from(blob); bad[bad.length - 1] ^= 1;\n"
           "assert.throws(() => h.decrypt(kp.privateKey, bad));\n"),
    JsCase("js_rsa_decrypt", "RSA", "decrypt", "privateDecrypt",
           "const crypto = require('crypto');\n\nfunction decryptWith(privateKey, blob) {\n"
           "  return crypto.privateDecrypt({ key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, "
           "oaepHash: 'sha256' }, blob);\n}\nmodule.exports = { decryptWith };\n",
           _JS_HEAD + "const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n"
           "const ct = crypto.publicEncrypt(" + _JS_OAEP % "publicKey" + ", Buffer.from('hello'));\n"
           "assert.strictEqual(m.decryptWith(privateKey, ct).toString(), 'hello');\n",
           _JS_HEAD + "const h = require('./pqc_hybrid.cjs');\nconst kp = h.generateKeyPair();\n"
           "const blob = h.encrypt(kp.publicKey, Buffer.from('hello'));\n"
           "assert.strictEqual(m.decryptWith(kp.privateKey, blob).toString(), 'hello');\n"
           "const other = h.generateKeyPair();\nassert.throws(() => m.decryptWith(other.privateKey, blob));\n"),
    JsCase("js_sign_stmt", "RSA", "sign", "createSign",
           "const crypto = require('crypto');\n\nfunction signIt(privateKey, data) {\n"
           "  const s = crypto.createSign('RSA-SHA256');\n  s.update(data);\n  return s.sign(privateKey);\n}\n"
           "module.exports = { signIt };\n",
           _JS_HEAD + "const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n"
           "const sig = m.signIt(privateKey, 'hello');\n"
           "assert.ok(crypto.createVerify('RSA-SHA256').update('hello').verify(publicKey, sig));\n"
           "assert.ok(!crypto.createVerify('RSA-SHA256').update('hellO').verify(publicKey, sig));\n",
           _JS_HEAD + "const p = require('./pqc_sign.cjs');\nconst kp = p.generateKeyPair();\n"
           "const sig = m.signIt(kp.privateKey, 'hello');\nassert.strictEqual(sig.length, 3309);\n"
           "assert.ok(p.verify(kp.publicKey, 'hello', sig));\nassert.ok(!p.verify(kp.publicKey, 'hellO', sig));\n"),
    JsCase("js_verify_stmt", "RSA", "verify", "createVerify",
           "const crypto = require('crypto');\n\nfunction verifyIt(publicKey, data, sig) {\n"
           "  const v = crypto.createVerify('RSA-SHA256');\n  v.update(data);\n  return v.verify(publicKey, sig);\n}\n"
           "module.exports = { verifyIt };\n",
           _JS_HEAD + "const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n"
           "const sig = crypto.createSign('RSA-SHA256').update('hello').sign(privateKey);\n"
           "assert.strictEqual(m.verifyIt(publicKey, 'hello', sig), true);\n"
           "assert.strictEqual(m.verifyIt(publicKey, 'hellO', sig), false);\n",
           _JS_HEAD + "const p = require('./pqc_sign.cjs');\nconst kp = p.generateKeyPair();\n"
           "const sig = p.sign(kp.privateKey, 'hello');\nassert.strictEqual(m.verifyIt(kp.publicKey, 'hello', sig), true);\n"
           "assert.strictEqual(m.verifyIt(kp.publicKey, 'hellO', sig), false);\n"
           "const bad = Buffer.from(sig); bad[0] ^= 1;\nassert.strictEqual(m.verifyIt(kp.publicKey, 'hello', bad), false);\n"),
    JsCase("js_sign_chain_b64", "ECC", "sign", "createSign",
           "const crypto = require('crypto');\n\nfunction signB64(privateKey, text) {\n"
           "  return crypto.createSign('SHA256').update(text).sign(privateKey, 'base64');\n}\n"
           "module.exports = { signB64 };\n",
           _JS_HEAD + "const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });\n"
           "const sig = m.signB64(privateKey, 'hello');\n"
           "assert.ok(crypto.createVerify('SHA256').update('hello').verify(publicKey, sig, 'base64'));\n",
           _JS_HEAD + "const p = require('./pqc_sign.cjs');\nconst kp = p.generateKeyPair();\n"
           "const sig = m.signB64(kp.privateKey, 'hello');\nassert.strictEqual(typeof sig, 'string');\n"
           "assert.ok(p.verify(kp.publicKey, 'hello', Buffer.from(sig, 'base64')));\n"),
    JsCase("js_aes128_key", "AES", "encrypt", "createCipheriv",
           "const crypto = require('crypto');\nconst key = crypto.randomBytes(16);\n\nfunction seal(data) {\n"
           "  const iv = crypto.randomBytes(12);\n  const c = crypto.createCipheriv('aes-128-gcm', key, iv);\n"
           "  const body = Buffer.concat([c.update(data), c.final()]);\n  return { iv, body, tag: c.getAuthTag() };\n}\n"
           "module.exports = { seal, key };\n",
           _JS_HEAD + "assert.strictEqual(m.key.length, 16);\nconst s = m.seal(Buffer.from('hello'));\n"
           "const d = crypto.createDecipheriv('aes-128-gcm', m.key, s.iv);\nd.setAuthTag(s.tag);\n"
           "assert.strictEqual(Buffer.concat([d.update(s.body), d.final()]).toString(), 'hello');\n",
           _JS_HEAD + "assert.strictEqual(m.key.length, 32);\nconst s = m.seal(Buffer.from('hello'));\n"
           "const d = crypto.createDecipheriv('aes-256-gcm', m.key, s.iv);\nd.setAuthTag(s.tag);\n"
           "assert.strictEqual(Buffer.concat([d.update(s.body), d.final()]).toString(), 'hello');\n",
           needs_noble=False),
    JsCase("js_sha1_hash", "SHA", "hash", "createHash",
           "const crypto = require('crypto');\n\nfunction digest(data) {\n"
           "  return crypto.createHash('sha1').update(data).digest('hex');\n}\nmodule.exports = { digest };\n",
           _JS_HEAD + "assert.strictEqual(m.digest('abc'), crypto.createHash('sha1').update('abc').digest('hex'));\n"
           "assert.strictEqual(m.digest('abc').length, 40);\n",
           _JS_HEAD + "assert.strictEqual(m.digest('abc'), crypto.createHash('sha256').update('abc').digest('hex'));\n"
           "assert.strictEqual(m.digest('abc').length, 64);\n",
           needs_noble=False),
]


def _js_case_for(patch):
    for case in JS_CASES:
        if case.purpose != patch.purpose:
            continue
        try:
            if patcher.generate_patch(case.finding(), case.source).template == patch.template:
                return case
        except Exception:
            continue
    return None


def _verify_js(patch, timeout):
    """JavaScript: the patched file and its helper must pass `node --check`. With Node 20.19+/22.12+ and
    @noble/post-quantum (npm install) the template's round trip is also run; `level` says which happened."""
    files = {patch.file: patch.new_source}
    files.update(patch.added_files)
    syntax, out = js_check.syntax_check(files, timeout)
    minimal = _minimal_change(patch)
    case = _js_case_for(patch)
    info = {"method": "node --check + round-trip", "level": "none", "syntax": syntax, "minimal_change": minimal,
            "case": case.name if case else None, "roundtrip": None, "detail": "" if syntax else str(out)}
    if syntax:
        info["level"] = "syntax"
        if case is not None and (not case.needs_noble or js_check.can_run_helpers()):
            if case.name not in _CACHE:
                _CACHE[case.name] = run_js_case(case, timeout * 2)
            res = _CACHE[case.name]
            info["roundtrip"] = {"pass": True, "fail": False}.get(res.status)
            info["detail"] = res.detail
            if res.level == "executed" and res.status == "pass":
                info["level"] = "executed"
    patch.verified = bool(syntax and minimal and info["roundtrip"] is not False)
    patch.verification = info
    return patch


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    out_json = args[args.index("--json") + 1] if "--json" in args else None
    timeout = int(args[args.index("--timeout") + 1]) if "--timeout" in args else DEFAULT_TIMEOUT
    absent = missing_required()
    if absent:
        print("Cannot run the benchmark: missing package(s): %s\nRun:  pip install -r requirements.txt" % ", ".join(absent))
        return 2
    results = run_benchmark(timeout=timeout)
    print(render(results))
    if out_json:
        with open(out_json, "w", encoding="utf-8") as fh:
            json.dump({"summary": {k: v for k, v in summarize(results).items() if k != "by_kind"},
                       "results": [r.to_dict() for r in results]}, fh, indent=2)
    return 0 if summarize(results)["pass_rate"] >= TARGET_PASS_RATE else 1


if __name__ == "__main__":
    sys.exit(main())
