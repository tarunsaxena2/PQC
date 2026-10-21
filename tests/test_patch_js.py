"""Day 21: JavaScript templates (RSA encrypt/decrypt -> ML-KEM-768 + AES-256-GCM, createSign/createVerify -> ML-DSA-65,
AES-128 -> AES-256, SHA-1/MD5 -> SHA-256), reason-only notes, JS import insertion, node verification."""
import base64
import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import js_check  # noqa: E402
import patch_core as core  # noqa: E402
import patch_templates_js as TJ  # noqa: E402
import patch_verify as V  # noqa: E402
import patcher  # noqa: E402

HAS_NODE = js_check.node_available()
HAS_NOBLE = js_check.can_run_helpers()
needs_node = pytest.mark.skipif(not HAS_NODE, reason="needs Node.js")
needs_noble = pytest.mark.skipif(not HAS_NOBLE, reason="needs Node 20.19+/22.12+ and `npm install` (@noble/post-quantum)")


def jfinding(line, primitive="RSA", purpose="encrypt", file="app.js", language="javascript"):
    return {"project": "p", "file": file, "line": line, "language": language, "primitive": primitive,
            "usage_purpose": purpose, "pattern_id": "x", "confidence": "high", "key_size": None,
            "key_size_source": "unknown", "snippet": "", "flags": []}


def patch(src, line, primitive="RSA", purpose="encrypt", file="app.js", language="javascript"):
    return patcher.generate_patch(jfinding(line, primitive, purpose, file, language), textwrap.dedent(src).lstrip("\n"))


def after(p):
    return p.new_source


# ---------------------------------------------------------------------------
# RSA encryption
# ---------------------------------------------------------------------------
def test_publicencrypt_object_key_is_replaced():
    p = patch("""
        const crypto = require('crypto');
        function enc(pub, data) {
          return crypto.publicEncrypt({ key: pub, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, data);
        }
    """, 3)
    assert p.status == "generated" and p.template == "js_cipher"
    assert "return pqcHybrid.encrypt(pub, data);" in after(p)
    assert "const pqcHybrid = require('./pqc_hybrid.cjs');" in after(p).split("\n")[1]
    assert any("padding" in n and "oaepHash" in n for n in p.notes)
    assert "pqc_hybrid.cjs" in p.added_files and p.deps == ["@noble/post-quantum@0.5.2"]


def test_privatedecrypt_and_plain_key_argument():
    p = patch("""
        const crypto = require('crypto');
        const out = crypto.privateDecrypt(privateKey, blob);
    """, 2, purpose="decrypt")
    assert "const out = pqcHybrid.decrypt(privateKey, blob);" in after(p)


def test_multiline_call_is_one_edit():
    p = patch("""
        const crypto = require('crypto');
        const ct = crypto.publicEncrypt(
          { key: pub, padding: crypto.constants.RSA_PKCS1_PADDING },
          Buffer.from('x')
        );
        console.log(ct);
    """, 2)
    assert p.status == "generated"
    assert "const ct = pqcHybrid.encrypt(pub, Buffer.from('x'));" in after(p)
    assert "console.log(ct);" in after(p) and "RSA_PKCS1_PADDING" not in after(p)


def test_inline_require_prefix_and_trailing_chain():
    p = patch("""
        const x = require('crypto').publicEncrypt(pub, data).toString('base64');
    """, 1)
    assert "const x = pqcHybrid.encrypt(pub, data).toString('base64');" in after(p)


def test_passphrase_and_spread_are_refused_with_reason():
    p = patch("const o = crypto.privateDecrypt({ key: pem, passphrase: 'x' }, blob);\n", 1, purpose="decrypt")
    assert p.status == "unsupported" and "passphrase" in p.notes[0]
    p = patch("const o = crypto.publicEncrypt({ ...opts }, blob);\n", 1)
    assert p.status == "unsupported" and "spread" in p.notes[0]


def test_publicdecrypt_is_not_treated_as_encryption():
    p = patch("const o = crypto.publicDecrypt(pub, sig);\n", 1, purpose="decrypt")
    assert p.status == "unsupported" and "ML-DSA" in p.notes[0]


def test_esm_file_gets_an_import_statement():
    p = patch("""
        import crypto from 'node:crypto';
        import fs from 'fs';

        export const enc = (pub, d) => crypto.publicEncrypt(pub, d);
    """, 4, file="lib.mjs")
    lines = after(p).split("\n")
    assert lines[2] == "import pqcHybrid from './pqc_hybrid.cjs';"
    assert "export const enc = (pub, d) => pqcHybrid.encrypt(pub, d);" in after(p)


def test_helper_goes_next_to_the_patched_file():
    p = patch("const c = crypto.publicEncrypt(pub, d);\n", 1, file="src/web/crypto.js")
    assert list(p.added_files) == ["src/web/pqc_hybrid.cjs"]


def test_typescript_is_refused_with_reason():
    p = patch("const c = crypto.publicEncrypt(pub, d);\n", 1, file="a.ts", language="typescript")
    assert p.status == "unsupported" and "TypeScript" in p.notes[0]


# ---------------------------------------------------------------------------
# signatures
# ---------------------------------------------------------------------------
SIGN_STMT = """
    const crypto = require('crypto');
    function sign(data, key) {
      const s = crypto.createSign('RSA-SHA256');
      s.update(data);
      return s.sign(key);
    }
"""


def test_sign_statements_become_one_call():
    p = patch(SIGN_STMT, 3, purpose="sign")
    assert p.status == "generated" and p.template == "js_signature"
    body = after(p)
    assert "return pqcSign.sign(key, data);" in body and "createSign" not in body and "s.update" not in body
    assert "const pqcSign = require('./pqc_sign.cjs');" in body and "pqc_sign.cjs" in p.added_files
    assert any("3309" in n for n in p.notes)


def test_verify_with_options_key_and_encodings():
    p = patch("""
        const crypto = require('crypto');
        function ok(data, pub, sigB64) {
          const v = crypto.createVerify('SHA256');
          v.update(data, 'utf8');
          return v.verify({ key: pub, padding: crypto.constants.RSA_PKCS1_PSS_PADDING }, sigB64, 'base64');
        }
    """, 3, primitive="ECC", purpose="verify")
    assert "return pqcSign.verify(pub, data, Buffer.from(sigB64, 'base64'));" in after(p)


def test_chain_with_output_encoding_and_trailing_call():
    p = patch("""
        const crypto = require('crypto');
        const sig = crypto.createSign('SHA256').update(body).sign(key, 'hex').toUpperCase();
    """, 2, purpose="sign")
    assert "const sig = pqcSign.sign(key, body).toString('hex').toUpperCase();" in after(p)


def test_update_with_hex_input_encoding():
    p = patch("""
        const crypto = require('crypto');
        const sig = crypto.createSign('SHA256').update(hexData, 'hex').sign(key);
    """, 2, purpose="sign")
    assert "pqcSign.sign(key, Buffer.from(hexData, 'hex'))" in after(p)


def test_signature_refusals_say_why():
    twice = patch("""
        const crypto = require('crypto');
        function f(d1, d2, key) {
          const s = crypto.createSign('RSA-SHA256');
          s.update(d1);
          s.update(d2);
          return s.sign(key);
        }
    """, 3, purpose="sign")
    assert twice.status == "unsupported" and "2 times" in twice.notes[0]
    other = patch("""
        const crypto = require('crypto');
        function f(d, key, out) {
          const s = crypto.createSign('RSA-SHA256');
          s.update(d);
          s.pipe(out);
          return s.sign(key);
        }
    """, 3, purpose="sign")
    assert other.status == "unsupported" and "line 5" in other.notes[0]
    wrong = patch("""
        const crypto = require('crypto');
        function f(d, key) {
          const s = crypto.createSign('RSA-SHA256');
          s.update(d);
          return s.verify(key, d);
        }
    """, 3, purpose="sign")
    assert wrong.status == "unsupported"


def test_unrelated_use_of_a_same_named_variable_outside_the_block_is_ignored():
    p = patch("""
        const crypto = require('crypto');
        function a(d, key) {
          const s = crypto.createSign('RSA-SHA256');
          s.update(d);
          return s.sign(key);
        }
        function b(s) { return s.length; }
    """, 3, purpose="sign")
    assert p.status == "generated" and "function b(s)" in after(p)


def test_both_signature_patches_of_one_file_merge():
    src = textwrap.dedent(SIGN_STMT + """
    function verify(data, key, sig) {
      const v = crypto.createVerify('RSA-SHA256');
      v.update(data);
      return v.verify(key, sig);
    }
    """).lstrip("\n")
    a = patcher.generate_patch(jfinding(3, purpose="sign", file="s.js"), src)
    b = patcher.generate_patch(jfinding(9, purpose="verify", file="s.js"), src)
    assert a.status == b.status == "generated"
    both = core.apply_edits(src, [tuple(e) for e in a.edits] + [tuple(e) for e in b.edits], a.imports + b.imports)
    assert both.count("const pqcSign = require") == 1 and "pqcSign.verify(key, data, sig)" in both


# ---------------------------------------------------------------------------
# AES and SHA
# ---------------------------------------------------------------------------
def test_aes128_upgrades_algorithm_and_key_together():
    p = patch("""
        const crypto = require('crypto');
        const key = crypto.randomBytes(16);
        const c = crypto.createCipheriv('aes-128-gcm', key, iv);
    """, 3, primitive="AES")
    assert p.status == "generated" and p.template == "js_aes_256"
    assert "randomBytes(32)" in after(p) and "'aes-256-gcm'" in after(p)
    assert len(p.edits) == 2


def test_aes128_inline_key_and_scrypt():
    a = patch("const c = crypto.createCipheriv('aes-128-cbc', crypto.randomBytes(16), iv);\n", 1, primitive="AES")
    assert after(a).startswith("const c = crypto.createCipheriv('aes-256-cbc', crypto.randomBytes(32), iv);")
    b = patch("""
        const k = crypto.scryptSync(password, salt, 16);
        const d = crypto.createDecipheriv('aes-128-ctr', k, iv);
    """, 2, primitive="AES", purpose="decrypt")
    assert "scryptSync(password, salt, 32)" in after(b) and "aes-256-ctr" in after(b)


def test_aes128_ecb_adds_a_mode_note():
    p = patch("const key = crypto.randomBytes(16);\nconst c = crypto.createCipheriv('aes-128-ecb', key, null);\n", 2, primitive="AES")
    assert any("ECB" in n for n in p.notes)


def test_aes_refusals():
    for src, why in [
        ("const c = crypto.createCipheriv('aes-128-cbc', key, iv);\n", "elsewhere"),
        ("const c = crypto.createCipheriv('aes-128-cbc', Buffer.from('0123456789abcdef'), iv);\n", "literal"),
        ("const c = crypto.createCipheriv('aes-256-gcm', key, iv);\n", "nothing to change"),
        ("const key = crypto.randomBytes(16);\nkey2 = 1;\nconst key3 = 2;\nconst c = crypto.createCipheriv(ALG, key, iv);\n", ""),
    ]:
        line = src.count("\n")
        p = patch(src, line, primitive="AES")
        assert p.status == "unsupported", src
        assert why in " ".join(p.notes)


def test_hash_variants():
    assert "createHash('sha256')" in after(patch("const h = crypto.createHash('sha1');\n", 1, primitive="SHA", purpose="hash"))
    assert "createHmac('sha256', k)" in after(patch("const h = crypto.createHmac(\"md5\", k);\n", 1, primitive="SHA", purpose="hash")).replace('"', "'")
    assert "subtle.digest('SHA-256', d)" in after(patch("const h = await crypto.subtle.digest('SHA-1', d);\n", 1, primitive="SHA", purpose="hash"))
    strong = patch("const h = crypto.createHash('sha512');\n", 1, primitive="SHA", purpose="hash")
    assert strong.status == "unsupported" and "already" in strong.notes[0]


# ---------------------------------------------------------------------------
# recognised, not patched
# ---------------------------------------------------------------------------
def test_reason_only_templates():
    jwt = patch("const t = jwt.sign(payload, rsaKey, { algorithm: 'RS256' });\n", 1, purpose="sign")
    assert jwt.status == "unsupported" and "ML-DSA" in jwt.notes[0]
    web = patch("const k = await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048 }, true, ['encrypt']);\n",
                1, purpose="keygen")
    assert web.status == "unsupported" and "WebCrypto" in web.notes[0]
    ecdh = patch("const e = crypto.createECDH('prime256v1');\n", 1, primitive="ECC", purpose="key-agreement")
    assert ecdh.status == "unsupported" and "encapsulate" in ecdh.notes[0]
    keygen = patch("const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n", 1, purpose="keygen")
    assert keygen.status == "unsupported" and "pqcSign.generateKeyPair" in keygen.notes[0]


# ---------------------------------------------------------------------------
# import insertion (patch_core) and the tokenizer
# ---------------------------------------------------------------------------
def test_js_import_insertion_rules():
    f = core._js_import_insert_index
    assert f("const a = require('a');\nconst b = require('b');\nx();") == 1
    assert f("'use strict';\n// header\nx();") == 1
    assert f("import {\n  a,\n} from 'a';\nx();") == 2
    assert f("x();") == -1
    assert f("#!/usr/bin/env node\n'use strict';\nrun();") == 1


def test_mask_ignores_strings_and_comments():
    m = TJ.mask("a('(', \"x)\") // ) }\n/* ( */ `t${1}` b")
    assert m.count("(") == 1 and m.count(")") == 1 and "}" not in m


def test_call_with_parens_inside_strings():
    p = patch("const c = crypto.publicEncrypt({ key: k(')') }, Buffer.from('a,b)'));\n", 1)
    assert "pqcHybrid.encrypt(k(')'), Buffer.from('a,b)'))" in after(p)


# ---------------------------------------------------------------------------
# scanner -> patcher on the fixtures
# ---------------------------------------------------------------------------
def test_fixture_folder_end_to_end():
    import scan_service as svc
    folder = str(ROOT / "tests" / "lang_fixtures" / "js")
    findings = [f for f in svc.scan_folder(folder).findings if f["language"] == "javascript"]
    patches = patcher.generate_patches(findings, folder)
    done = {(p.file, p.line, p.template) for p in patches if p.status == "generated"}
    assert ("rsa_padding.js", 4, "js_cipher") in done and ("sign_verify.js", 4, "js_signature") in done
    assert ("sign_verify.js", 9, "js_signature") in done and ("hash_cipher.js", 3, "js_sha256") in done
    assert all(p.notes for p in patches if p.status == "unsupported")       # every refusal says why


# ---------------------------------------------------------------------------
# verification with node
# ---------------------------------------------------------------------------
@needs_node
def test_patched_fixtures_pass_node_check():
    import scan_service as svc
    folder = str(ROOT / "tests" / "lang_fixtures" / "js")
    findings = [f for f in svc.scan_folder(folder).findings if f["language"] == "javascript"]
    for p in patcher.generate_patches(findings, folder):
        if p.status != "generated":
            continue
        V.verify_patch(p)
        assert p.verification["syntax"] is True, (p.file, p.line, p.verification)
        assert p.verification["minimal_change"], (p.file, p.line)
        assert p.verified, (p.file, p.line, p.verification)


@needs_node
def test_broken_patch_is_not_verified():
    p = patch("const c = crypto.publicEncrypt(pub, d);\n", 1)
    p.new_source = p.new_source + "\nfunction (((\n"
    V.verify_patch(p)
    assert p.verified is False and p.verification["syntax"] is False


@needs_node
def test_esm_patch_is_syntax_checked_as_module():
    p = patch("import crypto from 'node:crypto';\nexport const e = (k, d) => crypto.publicEncrypt(k, d);\n", 2, file="m.js")
    V.verify_patch(p)
    assert p.verification["syntax"] is True


@needs_noble
def test_benchmark_cases_run_and_pass():
    results = [V.run_js_case(c) for c in V.JS_CASES]
    assert len(results) >= 5
    for r in results:
        assert r.status == "pass" and r.level == "executed", (r.name, r.detail)


@needs_noble
def test_verified_patch_reaches_executed_level():
    p = V.verify_patch(patch("function e(pub, d) {\n  return crypto.publicEncrypt(pub, d);\n}\n", 2))
    assert p.verified and p.verification["level"] == "executed" and p.verification["roundtrip"] is True


# ---------------------------------------------------------------------------
# the helpers talk to the Python helpers (same blob format, same signatures)
# ---------------------------------------------------------------------------
@needs_noble
def test_js_and_python_helpers_interoperate(tmp_path):
    pytest.importorskip("kyber_py")
    pytest.importorskip("dilithium_py")
    import patch_templates_py as TP
    import patch_templates_py_sign as TS
    (tmp_path / "pqc_hybrid.py").write_text(TP.HELPER_SOURCE, encoding="utf-8")
    (tmp_path / "pqc_sign.py").write_text(TS.SIGN_HELPER_SOURCE, encoding="utf-8")
    (tmp_path / "pqc_hybrid.cjs").write_text(TJ.HYBRID_JS, encoding="utf-8")
    (tmp_path / "pqc_sign.cjs").write_text(TJ.SIGN_JS, encoding="utf-8")
    sys.path.insert(0, str(tmp_path))
    try:
        import importlib
        ph, ps = importlib.import_module("pqc_hybrid"), importlib.import_module("pqc_sign")
        env = dict(os.environ, NODE_PATH=js_check.noble_dir())

        def node(code):
            r = subprocess.run(["node", "--no-warnings", "-e", code], cwd=tmp_path, env=env, capture_output=True, text=True)
            assert r.returncode == 0, r.stderr
            return r.stdout.strip()

        b64 = lambda b: base64.b64encode(b).decode()           # noqa: E731
        ek, dk = ph.generate_keypair()
        blob = ph.kem_encrypt(ek, b"from python")
        assert node("const h=require('./pqc_hybrid.cjs');console.log(h.decrypt(Buffer.from('%s','base64'),"
                    "Buffer.from('%s','base64')).toString())" % (b64(dk), b64(blob))) == "from python"
        out = json.loads(node("const h=require('./pqc_hybrid.cjs');const k=h.generateKeyPair();console.log(JSON.stringify("
                              "{sk:k.privateKey.toString('base64'),blob:h.encrypt(k.publicKey,'from js').toString('base64')}))"))
        assert ph.kem_decrypt(base64.b64decode(out["sk"]), base64.b64decode(out["blob"])) == b"from js"
        pk, sk = ps.generate_signing_keypair()
        sig = ps.dsa_sign(sk, b"msg")
        assert node("const p=require('./pqc_sign.cjs');console.log(p.verify(Buffer.from('%s','base64'),'msg',"
                    "Buffer.from('%s','base64')))" % (b64(pk), b64(sig))) == "true"
        out = json.loads(node("const p=require('./pqc_sign.cjs');const k=p.generateKeyPair();console.log(JSON.stringify("
                              "{pk:k.publicKey.toString('base64'),sig:p.sign(k.privateKey,'msg').toString('base64')}))"))
        assert ps.dsa_verify(base64.b64decode(out["pk"]), b"msg", base64.b64decode(out["sig"])) is True
        assert ps.dsa_verify(base64.b64decode(out["pk"]), b"msG", base64.b64decode(out["sig"])) is False
    finally:
        sys.path.remove(str(tmp_path))
        sys.modules.pop("pqc_hybrid", None)
        sys.modules.pop("pqc_sign", None)
