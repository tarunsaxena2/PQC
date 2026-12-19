"""Week 5: the syntax-tree rules (src/py_api_rules.py), the held-out recall sets, and the pipeline on the new finding types."""
import io
import os
import sys
import zipfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from src.py_api_rules import detect_api_rules  # noqa: E402
import recall_v2  # noqa: E402


def ids(code):
    return sorted((f["pattern_id"], f["primitive"]) for f in detect_api_rules("x.py", code))


# ---------- what must be found ----------

@pytest.mark.parametrize("code, expected", [
    ("import hashlib as hl\nhl.sha1(b'x')\n", [("HASH-WEAK", "SHA")]),
    ("from hashlib import md5\nmd5(b'x')\n", [("HASH-WEAK", "SHA")]),
    ("import hashlib\nhashlib.new('MD5', b'x')\n", [("HASH-WEAK", "SHA")]),
    ("import hashlib\nname = 'sha1'\nhashlib.new(name, b'x')\n", [("HASH-WEAK", "SHA")]),
    ("import hmac\nhmac.new(k, m, digestmod='sha1')\n", [("HASH-WEAK", "SHA")]),
    ("from cryptography.hazmat.primitives import hashes\nhashes.Hash(hashes.SHA1())\n", [("HASH-WEAK", "SHA")]),
    ("import uuid\nuuid.uuid5(uuid.NAMESPACE_DNS, 'a')\n", [("HASH-WEAK", "SHA")]),
    ("import jwt\njwt.encode(p, k, algorithm='PS256')\n", [("JWT-RSA-ALG", "RSA")]),
    ("import jwt\njwt.encode(p, k, 'ES384')\n", [("JWT-ECC-ALG", "ECC")]),
    ("import jwt\nALG = 'RS256'\njwt.encode(p, k, algorithm=ALG)\n", [("JWT-RSA-ALG", "RSA")]),
    ("import jwt\njwt.decode(t, k, algorithms=['RS256', 'ES256'])\n", [("JWT-ECC-ALG", "ECC"), ("JWT-RSA-ALG", "RSA")]),
    ("import rsa\nrsa.sign(m, key, 'SHA-256')\n", [("RSA-SIGN-PYTHON-RSA", "RSA")]),
    ("from Crypto.Cipher import DES3\nDES3.new(k, DES3.MODE_CBC, iv)\n", [("DES3-NEW-PYCRYPTODOME", "3DES")]),
    ("from Crypto.Cipher import ARC4\nARC4.new(k)\n", [("RC4-NEW-PYCRYPTODOME", "RC4")]),
    ("import paramiko\nparamiko.RSAKey.generate(4096)\n", [("RSA-GEN-PARAMIKO", "RSA")]),
    ("import subprocess\nsubprocess.run(['openssl', 'genrsa', '2048'])\n", [("RSA-GEN-OPENSSL-CLI", "RSA")]),
    ("g.gen_key_input(key_type='RSA', key_length=4096)\n", [("RSA-GEN-KEYTOOL", "RSA")]),
])
def test_rule_finds_the_call(code, expected):
    got = ids("import hashlib, hmac, jwt, rsa, uuid, paramiko, subprocess\n" + code) if False else ids(code)
    assert got == expected


def test_key_size_is_read_from_a_literal_argument():
    f = detect_api_rules("x.py", "import paramiko\nparamiko.RSAKey.generate(4096)\n")[0]
    assert f["key_size"] == 4096 and f["modulus_bits"] == 4096 and f["usage_purpose"] == "keygen"
    g = detect_api_rules("x.py", "g.gen_key_input(key_type='RSA', key_length=3072)\n")[0]
    assert g["key_size"] == 3072


def test_purpose_comes_from_the_api_or_the_method_on_the_line():
    sign = detect_api_rules("x.py", "import jwt\njwt.encode(p, k, algorithm='RS256')\n")[0]
    check = detect_api_rules("x.py", "import jwt\njwt.decode(t, k, algorithms=['RS256'])\n")[0]
    assert (sign["usage_purpose"], check["usage_purpose"]) == ("sign", "verify")
    pad = detect_api_rules("x.py", "from cryptography.hazmat.primitives.asymmetric import padding\nkey.verify(s, m, padding.PKCS1v15(), h)\n")[0]
    assert pad["usage_purpose"] == "verify"


# ---------- what must NOT be found ----------

@pytest.mark.parametrize("code", [
    "import hashlib\nhashlib.sha256(b'x')\n",                                       # a strong hash is not this rule's business
    "def md5(x):\n    return x\nmd5(1)\n",                                           # a local function called md5
    "# hashlib.md5(x) is weak\nx = 1\n",                                              # comment
    '"""never call hashlib.new("md5")"""\nx = 1\n',                                   # docstring
    "msg = 'jwt.encode(p, k, algorithm=\"RS256\")'\n",                                # a string
    "import jwt\njwt.encode(p, k, algorithm='HS256')\n",                              # HMAC signing is not quantum-broken
    "import jwt\njwt.encode(p, k, algorithm=os.environ['ALG'])\n",                    # not a literal: no guess
    "from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.sign(m)\n",       # `rsa` here is not python-rsa
    "import hmac, hashlib\nhmac.new(k, m, hashlib.sha256)\n",                         # strong digest
    "ALG = 'RS256'\nALG = other()\nimport jwt\njwt.encode(p, k, algorithm=ALG)\n",    # a name that is not only ever a literal
    "x = uuid.uuid5\n",                                                               # not called
    "import subprocess\nsubprocess.run(['ls', '-l'])\n",
    "def broken(:\n    pass\n",                                                       # does not parse: the regex result stands
])
def test_rule_stays_quiet(code):
    assert ids(code) == []


def test_a_file_with_no_crypto_module_is_not_even_parsed():
    assert detect_api_rules("x.py", "print('hello')\n") == []


# ---------- held-out sets: regression locks and the off switch ----------

@pytest.mark.parametrize("name, found, expected, before", [("v2", 39, 39, 11), ("v3", 21, 26, 5), ("v4", 18, 18, 6)])
def test_recall_sets_do_not_regress_and_the_before_numbers_reproduce(name, found, expected, before, monkeypatch):
    folder = os.path.join(ROOT, "data", "recall_samples", recall_v2.SETS[name])
    monkeypatch.delenv("PQC_DISABLE_API_RULES", raising=False)
    now = recall_v2.run(folder)
    assert (now["found"], now["expected"]) == (found, expected) and now["negatives"] == 0
    monkeypatch.setenv("PQC_DISABLE_API_RULES", "1")
    assert recall_v2.run(folder)["found"] == before


def test_ground_truth_files_match_the_markers():
    import yaml
    for name, folder in recall_v2.SETS.items():
        path = os.path.join(ROOT, "data", "ground_truth_%s.yaml" % name)
        assert yaml.safe_load(open(path, encoding="utf-8")) == recall_v2.build_truth(os.path.join(ROOT, "data", "recall_samples", folder))


def test_heldout_doc_is_up_to_date():
    assert open(recall_v2.DOC, encoding="utf-8").read() == recall_v2.render_doc()


# ---------- the whole pipeline on the new finding types ----------

def test_scan_migrate_roadmap_and_reports_survive_the_new_primitives(api_client):
    from tests.conftest import register
    headers = register(api_client)
    pid = api_client.post("/projects", json={"name": "samples"}, headers=headers).json()["id"]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for sub in sorted(recall_v2.SETS.values()):
            base = os.path.join(ROOT, "data", "recall_samples", sub)
            for n in sorted(os.listdir(base)):
                if n.endswith(".py"):
                    z.write(os.path.join(base, n), sub + "/" + n)
    sid = api_client.post("/projects/%d/scans" % pid, headers=headers, files={"file": ("p.zip", buf.getvalue(), "application/zip")}).json()["id"]
    assert api_client.get("/scans/%d" % sid, headers=headers).json()["status"] == "done"
    items = api_client.get("/scans/%d/findings" % sid, headers=headers).json()["items"]
    algos = {i["algo"] for i in items}
    assert {"3DES", "RC4", "DES"} <= {a.upper() for a in algos} or {"DES", "RC4"} & {a.upper() for a in algos}
    assert api_client.get("/scans/%d/roadmap" % sid, headers=headers).status_code == 200
    assert api_client.get("/scans/%d/report/cbom" % sid, headers=headers).status_code == 200
    assert api_client.get("/scans/%d/report/pdf" % sid, headers=headers).status_code == 200
    assert api_client.post("/scans/%d/migrate?dry_run=true" % sid, headers=headers, json={}).status_code == 200
