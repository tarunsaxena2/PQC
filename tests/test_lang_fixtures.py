"""Day 6: the Java/JS fixtures and their expected-findings JSON are consistent.

These tests do not run a detector (that is Day 7+). They guard the ground truth
the detectors will be tested against: every expected line really contains the
API call it names, negative files expect nothing, and the sample code is
syntactically valid.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "lang_fixtures"
PRIMITIVES = {"RSA", "ECC", "DH", "DSA", "AES", "SHA", "RNG"}
FLAGS = {"NO_PADDING", "PKCS1_V15", "ECB", "WEAK_HASH", "INSECURE_RNG",
         "HARDCODED_KEY", "HARDCODED_IV", "SMALL_KEY"}
PURPOSES = {"keygen", "encrypt", "decrypt", "sign", "verify", "key-agreement",
            "hash", "random", "key-material"}
EXT = {"java": {".java"}, "js": {".js", ".ts"}}


def load(lang):
    return json.loads((FIX / lang / "expected.json").read_text(encoding="utf-8"))


def source_files(lang):
    return sorted(p for p in (FIX / lang).iterdir() if p.suffix in EXT[lang])


@pytest.mark.parametrize("lang", ["java", "js"])
def test_nine_files_each_with_an_expectation_entry(lang):
    files = source_files(lang)
    assert len(files) == 9
    assert {p.name for p in files} == set(load(lang))


@pytest.mark.parametrize("lang", ["java", "js"])
def test_expected_lines_contain_their_needle(lang):
    for name, entries in load(lang).items():
        lines = (FIX / lang / name).read_text(encoding="utf-8").splitlines()
        for e in entries:
            assert 1 <= e["line"] <= len(lines), (name, e)
            assert e["needle"] in lines[e["line"] - 1], (name, e)


@pytest.mark.parametrize("lang", ["java", "js"])
def test_vocabulary_and_no_duplicate_lines(lang):
    for name, entries in load(lang).items():
        seen = set()
        for e in entries:
            assert e["primitive"] in PRIMITIVES, (name, e)
            assert set(e["flags"]) <= FLAGS, (name, e)
            assert e["purpose"] in PURPOSES, (name, e)
            assert e["key_size"] is None or e["key_size"] >= 56, (name, e)
            assert e["line"] not in seen, (name, e)
            seen.add(e["line"])


@pytest.mark.parametrize("lang,neg", [("java", "SafeNoCrypto.java"), ("js", "safe_negative.js")])
def test_negative_fixture_expects_nothing(lang, neg):
    assert load(lang)[neg] == []


@pytest.mark.parametrize("lang", ["java", "js"])
def test_both_weak_and_safe_cases_exist(lang):
    entries = [e for v in load(lang).values() for e in v]
    assert any(e["flags"] for e in entries)            # vulnerable variants
    assert any(not e["flags"] for e in entries)        # safe-flag variants
    assert {"RSA", "ECC", "AES", "SHA"} <= {e["primitive"] for e in entries}


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
@pytest.mark.parametrize("p", source_files("js"), ids=lambda p: p.name)
def test_js_syntax(p):
    if p.suffix != ".js":
        pytest.skip("TypeScript is not checked by node --check")
    r = subprocess.run(["node", "--check", str(p)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr


@pytest.mark.skipif(shutil.which("javac") is None, reason="javac not installed")
def test_java_syntax(tmp_path):
    files = [str(p) for p in source_files("java")]
    r = subprocess.run(["javac", "-proc:none", "-d", str(tmp_path)] + files,
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
