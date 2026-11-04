"""Stego analyzer (Week 4): reading, detection, cipher identification, report, pipeline, page.

The pinned image and video projects (data/targets/...) are needed only for the tests that build the labelled test set;
those skip if a project is missing. Real Shor tests are marked slow (python -m pytest -m slow -q tests/test_stego_analyzer.py).
"""
import io
import json
import os
import random
import string
import sys
from pathlib import Path

import numpy as np
import pytest
from PIL import Image

from stego_analyzer import cipher_identify as ci
from stego_analyzer import detect_method, extract, pipeline, report as rpt, toy_attack
from src import risk_score as rs

ROOT = Path(__file__).resolve().parents[1]
IMAGE_PROJECT = ROOT / "data" / "targets" / "final-year-part1"
VIDEO_PROJECT = ROOT / "data" / "targets" / "steganography"
needs_projects = pytest.mark.skipif(not ((IMAGE_PROJECT / "lsb_stego.py").exists() and (VIDEO_PROJECT / "xor_lsb.py").exists()),
                                    reason="pinned image and video projects are not cloned in data/targets/")


def hide(text: str, mechanism="lsb", size=200, seed=0) -> np.ndarray:
    """Flat colour values with text hidden in the project's wire format (32-bit length + payload)."""
    rng = np.random.default_rng(seed)
    flat = rng.integers(0, 256, size * size * 3, dtype=np.uint8)
    data = text.encode()
    bits = np.array([int(b) for b in format(len(data), "032b")] + [int(b) for x in data for b in format(x, "08b")], dtype=np.uint8)
    seg = flat[:len(bits)]
    flat[:len(bits)] = (seg & 0xFE) | (bits if mechanism == "lsb" else (((seg >> 1) & 1) ^ bits))
    return flat


def png_bytes(flat, size=200) -> bytes:
    buf = io.BytesIO()
    Image.fromarray(flat.reshape(size, size, 3)).save(buf, format="PNG")
    return buf.getvalue()


def rsa_hex(msg: str, bits=128):
    sys.path.insert(0, str(IMAGE_PROJECT))
    from rsa_utils import encrypt_text, generate_keypair
    pub, _ = generate_keypair(bits)
    width = ((pub[1].bit_length() + 7) // 8) * 2
    return "".join(format(c, f"0{width}x") for c in encrypt_text(msg, pub)), pub


# ------------------------------------------------------------------------------------------------ extract
@pytest.mark.parametrize("source,reason", [(b"", "empty"), (io.BytesIO(b""), "empty"), (b"not an image at all", "not_an_image"),
                                           ("/no/such/file.png", "unreadable")])
def test_unreadable_inputs_give_a_reason(source, reason):
    with pytest.raises(extract.AnalyzerInputError) as err:
        extract.load_rgb(source)
    assert err.value.reason == reason


def test_truncated_png_and_tiny_image():
    data = png_bytes(hide("x"))
    with pytest.raises(extract.AnalyzerInputError) as err:
        extract.load_rgb(data[:len(data) // 2])
    assert err.value.reason == "unreadable"
    tiny = io.BytesIO()
    Image.fromarray(np.zeros((3, 3, 3), np.uint8)).save(tiny, format="PNG")
    with pytest.raises(extract.AnalyzerInputError) as err:
        extract.load_rgb(tiny.getvalue())
    assert err.value.reason == "too_small"


def test_image_is_read_like_the_pinned_code_reads_it():
    flat, info = extract.load_rgb(png_bytes(hide("HELLO")))
    assert flat.size == 200 * 200 * 3 and info["format"] == "PNG" and info["lossy"] is False
    assert extract.load_rgb(io.BytesIO(png_bytes(hide("HELLO"))))[0].tolist() == flat.tolist()


def test_the_two_mechanisms_read_different_bits_from_the_same_values():
    flat = np.array([0b00, 0b01, 0b10, 0b11] * 20, dtype=np.uint8)
    assert extract.bits(flat, "lsb", 0, 4).tolist() == [0, 1, 0, 1]
    assert extract.bits(flat, "xor_lsb", 0, 4).tolist() == [0, 1, 1, 0]
    with pytest.raises(ValueError):
        extract.bits(flat, "other", 0, 4)


@pytest.mark.parametrize("mechanism", ["lsb", "xor_lsb"])
def test_container_round_trip(mechanism):
    c = extract.read_container(hide("48656c6c6f", mechanism), mechanism)
    assert c["valid"] and c["payload"] == b"48656c6c6f" and c["length"] == 10


def test_container_rejects_an_impossible_header():
    flat = np.random.default_rng(3).integers(0, 256, 3000, dtype=np.uint8)
    flat[:32] |= 1                                              # header = 0xFFFFFFFF
    c = extract.read_container(flat, "lsb")
    assert not c["valid"] and c["payload"] is None and "holds at most" in c["reason"]


# ------------------------------------------------------------------------------------------------ detect
@pytest.mark.parametrize("mechanism", ["lsb", "xor_lsb"])
@pytest.mark.parametrize("text,kind", [("deadbeef" * 8, "hex"), ("HELLO QUANTUM", "text")])
def test_detects_each_mechanism_and_payload_kind(mechanism, text, kind):
    d = detect_method.detect(hide(text, mechanism))
    assert d["method"] == mechanism and d["kind"] == kind and d["payload"] == text.encode() and not d["damaged"]


def test_the_other_mechanism_is_rejected_for_the_right_reason():
    d = detect_method.detect(hide("deadbeef" * 8, "lsb"))
    assert d["tried"]["xor_lsb"]["accepted"] is False


def test_no_clean_image_is_taken_for_a_stego_image():
    rng = np.random.default_rng(11)
    flagged = 0
    for i in range(1500):
        n = 60 * 60 * 3
        flat = (rng.integers(0, 256, n, dtype=np.uint8) if i % 3 == 0 else
                np.clip(np.cumsum(rng.normal(0, 2, n)), 0, 255).astype(np.uint8) if i % 3 == 1 else np.zeros(n, np.uint8))
        flagged += detect_method.detect(flat)["method"] != "none"
    assert flagged == 0


def test_damaged_payload_is_flagged_not_dropped():
    flat = hide("ab" * 200)
    rng = np.random.default_rng(5)
    flat[32 + rng.choice(8 * 400, size=16, replace=False)] ^= 1
    d = detect_method.detect(flat)
    assert d["method"] == "lsb" and d["damaged"] is True


def test_a_flipped_header_bit_means_nothing_recognised():
    flat = hide("ab" * 50)
    flat[0] ^= 1
    assert detect_method.detect(flat)["method"] == "none"


def test_both_mechanisms_fitting_is_called_ambiguous():
    flat = hide("deadbeef" * 8, "lsb")
    flat &= 0xFD                                                # bit 1 = 0 everywhere: both readings are the same bits
    assert detect_method.detect(flat)["method"] == "ambiguous"


def test_statistics_are_information_only():
    d = detect_method.detect(hide("deadbeef" * 8))
    assert 0.3 < d["stats"]["ones_fraction_all"] < 0.7 and "ones_fraction_region" in d["stats"]


# ------------------------------------------------------------------------------------------------ cipher identification
def test_duplicate_pvalue_behaves_like_a_birthday_test():
    assert ci.duplicate_pvalue(10, 2, 0) == 1.0
    assert ci.duplicate_pvalue(10, 2, 4) < 1e-3                  # 4 repeats in 10 bytes: not chance
    assert ci.duplicate_pvalue(13, 4, 1) > 1e-3                  # one repeat among 13 two-byte blocks can be chance
    assert ci.duplicate_pvalue(13, 64, 1) < 1e-6                 # a repeat of a 256-bit block is never chance
    assert ci.duplicate_pvalue(280, 8, 1) < 1e-3


@needs_projects
def test_rsa_with_the_key_is_exact():
    for bits in (16, 64, 128, 256):
        text, pub = rsa_hex("HELLO QUANTUM", bits)
        r = ci.identify(text, tuple(pub))
        assert r["kind"] == "rsa_blocks" and r["modulus_bits"] == pub[1].bit_length() and r["key_matches"] is True
        assert r["modulus_source"] == "public key" and r["f4_level"] == "no_padding_deterministic"
        assert "textbook" in r["padding_hint"]


@needs_projects
def test_rsa_without_the_key_lists_candidates_that_contain_the_truth():
    random.seed(1)
    for bits in (16, 64, 128, 256):
        text, pub = rsa_hex("The quick brown fox jumps over the lazy dog", bits)
        r = ci.identify(text)
        assert r["kind"] == "rsa_blocks" and r["modulus_source"] == "estimate from block width"
        n = pub[1].bit_length()
        assert any(n <= c < n + 8 for c in r["modulus_bits_candidates"])


@needs_projects
def test_a_message_with_no_repeated_character_is_not_guessed():
    text, pub = rsa_hex("abcdefgh", 128)
    r = ci.identify(text)
    assert r["kind"] == "unrecognised"                                   # no repeat: nothing to see without the key
    assert ci.identify(text, tuple(pub))["kind"] == "rsa_blocks"        # with the key it is exact


@needs_projects
def test_a_wrong_key_does_not_fit():
    text, _ = rsa_hex("HELLO QUANTUM", 128)
    _, other = rsa_hex("x", 64)
    r = ci.identify(text, tuple(other))
    assert r["key_matches"] is False and r["modulus_source"] == "estimate from block width"


def test_mlkem_blob_is_recognised_by_layout():
    pytest.importorskip("kyber_py")
    from pqc_stego import hybrid
    ek, _ = hybrid.keygen()
    for n in (0, 13, 500):
        r = ci.identify(hybrid.to_hex(hybrid.encrypt(ek, os.urandom(n))))
        assert r["kind"] == "mlkem_hybrid" and r["message_bytes"] == n and r["is_post_quantum"] is True
    assert ci.identify(hybrid.to_hex(hybrid.encrypt(ek, b"x")), (65537, (1 << 255) + 7))["kind"] == "mlkem_hybrid"


def test_plaintext_odd_hex_empty_damaged_and_binary():
    assert ci.identify("HELLO QUANTUM")["kind"] == "plaintext"
    assert ci.identify("abc")["kind"] == "unrecognised"
    assert ci.identify("")["kind"] == "unrecognised"
    assert ci.identify("ab" * 40, damaged=True)["label"] == "damaged payload"
    assert ci.identify("abc\x01\x02")["kind"] == "unrecognised"
    assert ci.identify(os.urandom(64).hex())["kind"] == "unrecognised"       # random hex that is too short for a blob


@needs_projects
def test_known_limit_long_rsa_text_with_all_different_characters_looks_like_a_blob_without_the_key():
    """Documented limit (see cipher_identify.py): the key makes it exact, no key makes it a blob guess. Several keys."""
    for _ in range(8):
        text, pub = rsa_hex(string.ascii_letters + string.digits + " ,.!?", 128)
        assert ci.identify(text)["kind"] == "mlkem_hybrid"
        assert ci.identify(text, tuple(pub))["kind"] == "rsa_blocks"


def test_a_modulus_close_to_a_power_of_256_is_still_found_with_the_key():
    """Random data fits such a modulus almost every time, so only the whole-block check can separate it from a blob."""
    n = (1 << 256) - 189
    rnd = random.Random(4)
    blocks = list({rnd.randrange(n) for _ in range(67)})              # all different: no repeated block to help
    assert len(blocks) == 67
    text = "".join(format(b, "064x") for b in blocks)
    r = ci.identify(text, (65537, n))
    assert r["kind"] == "rsa_blocks" and r["modulus_bits"] == 256 and r["key_matches"] is True


def test_an_mlkem_blob_is_not_taken_for_rsa_by_a_key_that_fits_only_by_chance():
    pytest.importorskip("kyber_py")
    from pqc_stego import hybrid
    ek, _ = hybrid.keygen()
    n = (1 << 255) + 12345                                              # blocks of 64 hex digits fit about half the time
    for _ in range(10):
        r = ci.identify(hybrid.to_hex(hybrid.encrypt(ek, os.urandom(random.randint(0, 80)))), (65537, n))
        assert r["kind"] == "mlkem_hybrid"


# ------------------------------------------------------------------------------------------------ report and pipeline
def test_public_key_parsing():
    assert pipeline.parse_public_key("65537,3233") == (65537, 3233)
    assert pipeline.parse_public_key("3 15") == (3, 15)
    assert pipeline.parse_public_key('{"e": 5, "n": 21}') == (5, 21)
    assert pipeline.parse_public_key((5, 21)) == (5, 21) and pipeline.parse_public_key("") is None
    for bad in ("12345", "1,2,3", "a,b", "1,2"):
        with pytest.raises(ValueError):
            pipeline.parse_public_key(bad)


@needs_projects
def test_rsa_report_uses_the_risk_engine_and_a_labelled_estimate():
    text, pub = rsa_hex("HELLO QUANTUM", 128)
    r = pipeline.analyze(png_bytes(hide(text)), tuple(pub))
    assert r["status"] == "recognised" and r["method"]["name"] == "lsb" and r["cipher"]["modulus_bits"] == pub[1].bit_length()
    expected = rs.score_layer({"f1_kind": "shor", "modulus_bits": pub[1].bit_length(), "f4_level": "no_padding_deterministic",
                               "f6_kind": "keyless"})
    assert r["risk"]["overall"] == round(expected["overall"], 1) and r["risk"]["band"] == expected["band"]
    assert r["risk"]["basis"] == "exact modulus from the public key" and len(r["risk"]["z_scenarios"]) == 3
    assert r["estimate"]["logical_qubits"] == 2 * pub[1].bit_length() + 3 and "estimate" in r["estimate"]["label"]
    assert r["quantum"]["status"] == "not_requested" and r["recommendation"]["action"] == "migrate"
    assert "ML-KEM-768" in r["recommendation"]["technique"]


@needs_projects
def test_rsa_without_the_key_is_scored_over_candidates_with_the_worst_case_as_headline():
    text, pub = rsa_hex("The quick brown fox jumps over the lazy dog", 128)
    r = pipeline.analyze(png_bytes(hide(text)))
    assert "estimate" in r["risk"]["basis"] and r["risk"]["cases"] == len(r["cipher"]["modulus_bits_candidates"])
    assert r["risk"]["range_overall"][0] <= r["risk"]["overall"] == r["risk"]["range_overall"][1]
    assert r["quantum"]["status"] == "not_requested"


def test_mlkem_report_matches_the_before_after_inputs():
    pytest.importorskip("kyber_py")
    from pqc_stego import hybrid
    ek, _ = hybrid.keygen()
    r = pipeline.analyze(png_bytes(hide(hybrid.to_hex(hybrid.encrypt(ek, b"HELLO QUANTUM")), size=300), 300))
    assert r["cipher"]["kind"] == "mlkem_hybrid" and r["recommendation"]["action"] == "keep"
    expected = rs.score_layer({"f1_kind": "nist_pqc", "f4_level": "aead_or_oaep", "f6_kind": "keyless"})
    assert r["risk"]["overall"] == round(expected["overall"], 1) and r["risk"]["band"] == "Low"
    assert r["estimate"] is None


def test_plaintext_and_unrecognised_are_not_scored():
    p = pipeline.analyze(png_bytes(hide("HELLO QUANTUM")))
    assert p["cipher"]["kind"] == "plaintext" and p["risk"] is None and p["recommendation"]["action"] == "encrypt first"
    n = pipeline.analyze(png_bytes(np.random.default_rng(2).integers(0, 256, 200 * 200 * 3, dtype=np.uint8)))
    assert n["status"] == "unrecognised" and n["method"]["name"] == "none" and n["risk"] is None and n["recommendation"] is None
    assert "does not prove" in n["headline"]
    b = pipeline.analyze(b"junk")
    assert b["status"] == "unrecognised" and b["error"]["reason"] == "not_an_image" and b["risk"] is None


def test_jpeg_is_flagged_as_lossy():
    buf = io.BytesIO()
    Image.fromarray(np.random.default_rng(1).integers(0, 256, (100, 100, 3), dtype=np.uint8)).save(buf, format="JPEG")
    r = pipeline.analyze(buf.getvalue())
    assert r["input"]["lossy"] is True and r["status"] == "unrecognised"


def test_csv_pdf_and_json_exports(tmp_path):
    r = pipeline.analyze(png_bytes(hide("HELLO QUANTUM")))
    raw = rpt.to_csv_bytes(r)
    lines = raw.decode("utf-8-sig").splitlines()
    assert raw.startswith(b"\xef\xbb\xbf") and lines[0] == "field,value" and any(l.startswith("status,") for l in lines)
    assert rpt.to_pdf_bytes(r).startswith(b"%PDF-")
    assert rpt.to_pdf_bytes(pipeline.analyze(b"x")).startswith(b"%PDF-")
    assert json.loads(json.dumps(r, default=str))["schema_version"] == rpt.SCHEMA_VERSION
    assert rpt.csv_safe("=1+1").startswith("'") and rpt.csv_safe("-5") == "-5" and rpt.csv_safe(None) == ""
    evil = tmp_path / "=cmd.png"
    evil.write_bytes(png_bytes(hide("HELLO QUANTUM")))
    cells = rpt.to_csv_bytes(pipeline.analyze(evil)).decode("utf-8-sig")
    assert "'=cmd" in cells and ",=cmd" not in cells


def test_cli_writes_the_three_files(tmp_path, capsys):
    img = tmp_path / "s.png"
    img.write_bytes(png_bytes(hide("HELLO QUANTUM")))
    code = pipeline.main(["--input", str(img), "--json", str(tmp_path / "r.json"), "--csv", str(tmp_path / "r.csv"),
                          "--pdf", str(tmp_path / "r.pdf")])
    assert code == 0 and "LSB embedding" in capsys.readouterr().out
    assert json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))["status"] == "recognised"
    assert (tmp_path / "r.pdf").read_bytes().startswith(b"%PDF-")
    assert pipeline.main(["--input", str(img), "--public-key", "oops"]) == 2


# ------------------------------------------------------------------------------------------------ toy Shor (the quantum stage)
def _toy_blocks(n, e, text="HELLO"):
    return [pow(ch // n if i % 2 == 0 else ch % n, e, n) for ch in map(ord, text) for i in (0, 1)]


def test_toy_decrypt_needs_only_the_factors():
    blocks = _toy_blocks(15, 3)
    dec = toy_attack.decrypt_toy_blocks(blocks, 3, 15, 3, 5)
    assert dec["text"] == "HELLO" and dec["d"] == 3
    assert toy_attack.decrypt_toy_blocks([1, 2, 3], 3, 15, 3, 5)["text"] is None


def test_toy_limits_and_no_classical_factoring_in_the_module():
    assert toy_attack.is_toy(15) and toy_attack.is_toy(35) and not toy_attack.is_toy(36) and not toy_attack.is_toy(3)
    with pytest.raises(ValueError):
        toy_attack.break_with_shor(143, 7, [1, 2])
    src = Path(toy_attack.__file__).read_text(encoding="utf-8")
    assert "sympy" not in src and "factorint" not in src and "gcd" not in src


@pytest.mark.slow
def test_break_with_shor_writes_no_evidence_by_default():
    """data/quantum_runs.json is the evidence file: the analyzer must not touch it unless asked."""
    evidence = ROOT / "data" / "quantum_runs.json"
    before = evidence.read_bytes() if evidence.exists() else None
    res = toy_attack.break_with_shor(15, 3, _toy_blocks(15, 3))
    assert sorted((res["p"], res["q"])) == [3, 5] and res["saved"] is False and res["record_ids"] and res["text"] == "HELLO"
    assert (evidence.read_bytes() if evidence.exists() else None) == before


@pytest.mark.slow
@needs_projects
@pytest.mark.parametrize("n", [15, 21])
def test_real_shor_on_a_toy_key_recovers_the_message_and_writes_no_evidence(n, tmp_path):
    sys.path.insert(0, str(ROOT / "extras"))
    from stego_attack_toy import encode, make_toy_keys
    sympy = pytest.importorskip("sympy")
    from unittest import mock
    pub, _ = make_toy_keys(n)
    width = ((n.bit_length() + 7) // 8) * 2
    text = "".join(format(pow(m, pub[0], n), f"0{width}x") for m in encode("HELLO", n))
    evidence = ROOT / "data" / "quantum_runs.json"
    before = evidence.read_bytes() if evidence.exists() else None
    with mock.patch.object(sympy, "factorint", side_effect=AssertionError("classical factoring was called")):
        r = pipeline.analyze(png_bytes(hide(text)), pub, shor=True)
    assert r["quantum"]["status"] == "run" and r["quantum"]["message"] == "HELLO"
    assert sorted(r["quantum"]["factors"]) == sorted({15: (3, 5), 21: (3, 7)}[n]) and r["quantum"]["saved"] is False
    assert "Aer simulator, toy size" in r["quantum"]["label"]
    assert (evidence.read_bytes() if evidence.exists() else None) == before


@needs_projects
def test_shor_is_not_run_without_a_key_or_for_a_large_modulus():
    text, pub = rsa_hex("HELLO QUANTUM", 128)
    flat = hide(text)
    assert pipeline.analyze(png_bytes(flat), None, shor=True)["quantum"]["status"] == "not_applicable"
    q = pipeline.analyze(png_bytes(flat), tuple(pub), shor=True)["quantum"]
    assert q["status"] == "not_run" and "estimate" in q["label"]


# ------------------------------------------------------------------------------------------------ the labelled test set
@pytest.fixture(scope="module")
def testset(tmp_path_factory):
    sys.path.insert(0, str(ROOT / "extras"))
    from make_analyzer_testset import generate
    folder = tmp_path_factory.mktemp("analyzer_testset")
    generate(folder, IMAGE_PROJECT, VIDEO_PROJECT)
    return folder


@needs_projects
def test_every_labelled_image_is_answered_correctly(testset):
    sys.path.insert(0, str(ROOT / "extras"))
    from run_analyzer_testset import run
    result = run(testset)
    wrong = [(r["name"], r["problems"]) for r in result["rows"] if not r["ok"]]
    assert wrong == [] and result["cases"] == 23
    assert result["without_key"]["correct"] == result["without_key"]["total"] == 6
    assert set(result["by_group"]) == {"clean", "positive", "other", "broken", "damaged"}


@needs_projects
def test_the_test_set_has_no_private_key_and_covers_every_group(testset):
    manifest = json.loads((testset / "manifest.json").read_text(encoding="utf-8"))
    text = (testset / "manifest.json").read_text(encoding="utf-8")
    assert "private" not in text and '"d"' not in text
    assert {c["group"] for c in manifest} == {"clean", "positive", "other", "broken", "damaged"}
    assert {c["expected"]["method"] for c in manifest} == {"none", "lsb", "xor_lsb"}
    assert {c["expected"]["cipher_kind"] for c in manifest} >= {"rsa_blocks", "mlkem_hybrid", "plaintext", None}


@needs_projects
def test_the_pinned_projects_are_not_modified_by_the_generator(testset):
    for project in (IMAGE_PROJECT, VIDEO_PROJECT):
        assert not list(project.glob("*.png")), "the generator must write outside the pinned projects"


# ------------------------------------------------------------------------------------------------ page
def _page():
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest
    from tests import APPTEST_TIMEOUT
    return AppTest.from_file(str(ROOT / "src" / "pqcweb" / "page_analyzer.py"), default_timeout=APPTEST_TIMEOUT)


def test_page_asks_for_an_image_first():
    at = _page().run()
    assert not at.exception, at.exception
    assert len(at.text_input) == 1 and len(at.checkbox) == 2 and any("Choose an image" in i.value for i in at.info)


@needs_projects
def test_page_shows_the_result_for_an_uploaded_image(monkeypatch):
    import streamlit as st
    text, pub = rsa_hex("HELLO QUANTUM", 128)
    upload = io.BytesIO(png_bytes(hide(text)))
    upload.name = "stego.png"
    monkeypatch.setattr(st, "file_uploader", lambda *a, **k: upload)
    at = _page()
    at.run()
    at.text_input(key="sa_key").set_value(f"{pub[0]},{pub[1]}").run()
    assert not at.exception, at.exception
    assert any("LSB embedding" in s.value for s in at.success)
    assert len(at.metric) == 3 and any(m.label == "Overall %" for m in at.metric)
    at.text_input(key="sa_key").set_value("garbage").run()
    assert not at.exception and any("public key could not be read" in e.value for e in at.error)
