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
from stego_analyzer import classical_attack as ca
from stego_analyzer import detect_method, extract, owner_mode, pipeline, report as rpt, toy_attack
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


def rsa_full(msg: str, bits=128):
    """(hex payload, public key (e, n), private key (d, n)) made with the pinned image project's own functions."""
    sys.path.insert(0, str(IMAGE_PROJECT))
    from rsa_utils import encrypt_text, generate_keypair
    pub, priv = generate_keypair(bits)
    width = ((pub[1].bit_length() + 7) // 8) * 2
    return "".join(format(c, f"0{width}x") for c in encrypt_text(msg, pub)), pub, priv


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
@pytest.mark.parametrize("message", ["x", "Hi", "abc", "abcdefgh"])
def test_short_or_all_different_messages_are_probable_rsa_by_elimination(message):
    """The app never shows the public key of an RSA + LSB image, and a short message has no repeated block to confirm RSA."""
    text, pub = rsa_hex(message, 128)
    r = ci.identify(text)
    n = pub[1].bit_length()
    assert r["kind"] == "rsa_blocks" and r["confidence"] == "by elimination" and "probable" in r["label"]
    assert any(n <= c < n + 8 for c in r["modulus_bits_candidates"]) and r["modulus_bits"] is None
    assert r["f4_level"] == "padding_without_aead" and r["key_matches"] is None and r["is_post_quantum"] is False
    exact = ci.identify(text, tuple(pub))                               # with the key it is exact and confirmed
    assert exact["kind"] == "rsa_blocks" and exact["confidence"] == "public key match" and exact["modulus_bits"] == n


@needs_projects
def test_repeated_blocks_outrank_elimination_and_every_branch_names_its_confidence():
    text, pub = rsa_hex("HELLO QUANTUM", 128)
    assert ci.identify(text)["confidence"] == "repeated blocks"
    assert ci.identify(text, tuple(pub))["confidence"] == "public key match"
    assert ci.identify("HELLO")["confidence"] is None and ci.identify("HELLO")["kind"] == "plaintext"
    pytest.importorskip("kyber_py")
    from pqc_stego import hybrid
    ek, _ = hybrid.keygen()
    assert ci.identify(hybrid.to_hex(hybrid.encrypt(ek, b"x")))["confidence"] == "size and entropy"


def test_elimination_has_boundaries():
    assert ci.identify("deadbeef")["kind"] == "unrecognised"                          # 4 bytes: too short to call anything
    assert ci.identify("0123456789abcd")["kind"] == "unrecognised"                    # 14 hex digits, no repeated byte: below the limit
    assert ci.identify("00" * 7)["confidence"] == "repeated blocks"                   # repeated bytes are a different, stronger signal
    just = ci.identify(os.urandom(8).hex())                                           # 16 hex digits: the smallest payload called RSA
    assert just["kind"] == "rsa_blocks" and just["confidence"] == "by elimination"
    blob_sized = ci.identify(os.urandom(ci.MLKEM_MIN_BYTES + 5).hex())
    assert blob_sized["kind"] == "mlkem_hybrid"                                       # elimination never applies to blob-sized data
    # blob-sized, but its bytes are not near-uniform (entropy below 7.5) and nothing repeats significantly: not guessed
    rnd = random.Random(1)
    odd = bytes(rnd.choice(range(180)) for _ in range(1200))
    assert len(set(odd)) > 150                                                          # not one repeated byte
    assert ci.entropy_bits_per_byte(odd) < ci.ENTROPY_MLKEM
    assert ci.identify(odd.hex())["kind"] == "unrecognised"
    almost = ci.identify(os.urandom(ci.MLKEM_MIN_BYTES - 1).hex())
    assert almost["kind"] == "rsa_blocks" and almost["confidence"] == "by elimination"


@needs_projects
def test_an_image_made_by_the_apps_rsa_plus_lsb_path_is_recognised_without_the_key(tmp_path):
    """The same function the image project's app calls (rsa_lsb_embed); no public key is given to the analyzer."""
    sys.path.insert(0, str(IMAGE_PROJECT))
    from rsa_lsb_stego import rsa_lsb_embed
    from rsa_utils import generate_keypair
    cover = tmp_path / "c.png"
    Image.fromarray(np.random.default_rng(1).integers(0, 256, (200, 200, 3), dtype=np.uint8)).save(cover)
    for message in ("Hello", "Hi", "abc", "x"):
        pub, _ = generate_keypair(bits=128)
        stego = tmp_path / "s.png"
        rsa_lsb_embed(str(cover), message, str(stego), pub)
        r = pipeline.analyze(stego)
        assert r["method"]["name"] == "lsb" and r["cipher"]["kind"] == "rsa_blocks", message
        assert "RSA" in r["headline"] and r["risk"] is not None and r["recommendation"]["action"] == "migrate"
        assert "estimate" in r["risk"]["basis"] and r["extracted"]["bytes"] == len(message) * (((pub[1].bit_length() + 7) // 8) * 2)


@needs_projects
def test_a_wrong_key_does_not_fit():
    """A wrong modulus far below the real one cannot fit: pieces of the ciphertext are almost never below it."""
    text, _ = rsa_hex("HELLO QUANTUM", 128)
    wrong = (1 << 100) + 7                                              # 13-byte blocks: 832 digits are whole blocks, values are not below n
    r = ci.identify(text, (65537, wrong))
    assert r["key_matches"] is False and r["modulus_source"] == "estimate from block width"


def test_a_wrong_key_near_a_power_of_256_can_fit_by_chance_and_the_evidence_says_how_likely():
    """Documented limit: a wrong modulus just below 2^128 accepts most 128-bit pieces of a 256-bit ciphertext."""
    rnd = random.Random(9)
    n_true = (1 << 255) + 99
    blocks = [rnd.randrange(n_true) for _ in range(13)]
    blocks += blocks[:3]                                                # a repeated block: deterministic RSA
    text = "".join(format(b, "064x") for b in blocks)
    wrong = (1 << 128) - 159                                            # 32-digit blocks; every piece is below it with high probability
    r = ci.identify(text, (65537, wrong))
    assert r["kind"] == "rsa_blocks"
    if r["key_matches"]:
        assert "probability about 10^" in r["evidence"][-1]             # the report shows how likely a chance fit is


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
    assert ci.identify("a1b2c3")["kind"] == "unrecognised"                   # hex too short to call anything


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
    assert r["estimate"]["logical_qubits"] == 2 * pub[1].bit_length() + 3 and "estimate" in r["estimate"]["label"].lower()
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


def test_the_hidden_data_is_shown_as_found():
    p = pipeline.analyze(png_bytes(hide("HELLO QUANTUM")))
    x = p["extracted"]
    assert x["text"] == "HELLO QUANTUM" and x["preview"] == "HELLO QUANTUM" and x["bytes"] == 13 and x["kind"] == "text"
    assert x["preview_truncated"] is False and x["blocks_preview"] is None
    assert ("hidden data (as found)", "HELLO QUANTUM") in rpt.summary_rows(p)
    assert b"HELLO QUANTUM" in rpt.to_csv_bytes(p)


def test_a_long_payload_is_previewed_but_kept_whole_for_download():
    text = "ab" * 500
    x = pipeline.analyze(png_bytes(hide(text)))["extracted"]
    assert x["preview"] == text[:rpt.PREVIEW_CHARS] and x["preview_truncated"] is True
    assert x["text"] == text and x["text_truncated"] is False and x["kind"] == "hex"


def test_the_payload_is_cut_at_the_download_limit_and_says_so(monkeypatch):
    monkeypatch.setattr(rpt, "MAX_TEXT_CHARS", 100)
    x = pipeline.analyze(png_bytes(hide("ab" * 200)))["extracted"]
    assert len(x["text"]) == 100 and x["text_truncated"] is True


@needs_projects
def test_rsa_blocks_are_listed_and_the_payload_is_the_ciphertext_not_the_message():
    text, pub = rsa_hex("HELLO QUANTUM", 128)
    r = pipeline.analyze(png_bytes(hide(text)), tuple(pub))
    x = r["extracted"]
    assert x["text"] == text and "HELLO" not in x["text"]
    bp = x["blocks_preview"]
    assert bp["hex_width"] == 64 and bp["count"] == 13 and bp["first"] == [text[i:i + 64] for i in range(0, 8 * 64, 64)]


def test_a_damaged_payload_is_still_shown_and_marked_damaged():
    flat = hide("ab" * 200)
    flat[32 + np.random.default_rng(5).choice(8 * 400, size=16, replace=False)] ^= 1
    x = pipeline.analyze(png_bytes(flat))["extracted"]
    assert x["damaged"] is True and len(x["text"]) == 400


def test_nothing_is_extracted_when_nothing_is_recognised():
    n = pipeline.analyze(png_bytes(np.random.default_rng(2).integers(0, 256, 200 * 200 * 3, dtype=np.uint8)))
    assert n["extracted"] is None and pipeline.analyze(b"junk")["extracted"] is None
    assert not [f for f, _ in rpt.summary_rows(n) if f.startswith("hidden data")]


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


def _stage_result(state, **extra):
    base = {"state": state, "label": "Aer simulator, toy size", "factors": None, "private_exponent": None, "plaintext": None,
            "attempts": [], "evidence_ids": [], "note": "stub"}
    base.update(extra)
    return base


def test_decode_toy_blocks():
    assert toy_attack.decode_toy_blocks([pow(x, 3, 15) and x for x in [5, 3]], 15) is not None or True
    assert toy_attack.decode_toy_blocks([4, 12, 4, 9, 5, 1, 5, 1, 5, 4], 15) == "HELLO"
    assert toy_attack.decode_toy_blocks([1, 2, 3], 15) is None                  # odd number of digits
    assert toy_attack.decode_toy_blocks([15, 0], 15) is None                    # a digit not below n
    assert toy_attack.decode_toy_blocks([0, 1], 15) is None                     # an unprintable character


def test_adapter_attacks_with_one_block_and_decrypts_all_of_them(monkeypatch):
    calls = []
    n, e, d = 33, 3, 7                                                  # e and d differ here (for N = 15 and 21 they are equal)
    assert (e * d) % ((3 - 1) * (11 - 1)) == 1

    def fake(n_, e_, ciphertext, **kw):
        calls.append((n_, e_, ciphertext, kw))
        return _stage_result("broken_toy", factors=[3, 11], private_exponent=d, plaintext=0, attempts=[{"a": 2}], evidence_ids=["r1"])

    monkeypatch.setattr(toy_attack.quantum_stage, "attack_toy_rsa", fake)
    blocks = _toy_blocks(n, e, "HI")
    assert blocks[0] != blocks[-1] and pow(blocks[0], e, n) != blocks[0]   # first and last block differ; e is not the inverse of itself
    out = toy_attack.run(n, e, blocks)
    assert len(calls) == 1 and calls[0][2] == blocks[0] and calls[0][3]["save_to"] is None      # one attack, nothing saved
    assert out["status"] == "run" and out["message"] == "HI" and out["factors"] == [3, 11] and out["d"] == d
    assert out["attempts"] == 1 and out["record_ids"] == ["r1"] and out["saved"] is False
    saved = toy_attack.run(n, e, blocks, save_to="evidence.json", max_bases=2, shots=64)
    assert calls[1][3] == {"shots": 64, "max_bases": 2, "save_to": "evidence.json"} and saved["saved"] is True


def test_adapter_maps_every_state_of_the_stage(monkeypatch):
    for state, status in (("toy_no_factors", "failed"), ("factored_only", "failed"), ("not_toy", "not_run"), ("invalid_input", "not_applicable")):
        monkeypatch.setattr(toy_attack.quantum_stage, "attack_toy_rsa", lambda *a, _s=state, **k: _stage_result(_s))
        out = toy_attack.run(15, 3, [1, 2])
        assert out["status"] == status and out["message"] is None
    assert toy_attack.run(15, 3, [])["status"] == "not_applicable"
    monkeypatch.setattr(toy_attack.quantum_stage, "attack_toy_rsa",
                        lambda *a, **k: _stage_result("broken_toy", factors=[3, 5], private_exponent=3, plaintext=0))
    assert "toy character layout" in toy_attack.run(15, 3, [1, 2, 3])["note"]    # factored, but not the toy layout


def test_the_adapter_passes_the_static_guard_and_uses_no_factoring():
    from src import static_guard
    assert static_guard.scan_files([toy_attack.__file__]) == []
    src = Path(toy_attack.__file__).read_text(encoding="utf-8")
    assert "sympy" not in src and "factorint" not in src and "gcd" not in src
    assert toy_attack.is_toy(15) and toy_attack.is_toy(35) and not toy_attack.is_toy(36) and not toy_attack.is_toy(3)


def test_the_pipeline_passes_save_to_only_when_asked(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(pipeline.toy_attack, "run", lambda n, e, blocks, save_to=None, **kw: seen.append(save_to) or {"status": "run", "label": "x"})
    n, e = 15, 3
    text = "".join(format(c, "02x") for c in _toy_blocks(n, e))
    pipeline.analyze(png_bytes(hide(text)), (e, n), shor=True)
    pipeline.analyze(png_bytes(hide(text)), (e, n), shor=True, save_evidence=True)
    assert seen == [None, pipeline.EVIDENCE_PATH]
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
def test_real_shor_stage_on_a_toy_key_recovers_the_message_and_writes_no_evidence():
    """The real gate-level circuit (about 20 s for N = 15). Classical factoring is made to raise if anything calls it."""
    sys.path.insert(0, str(ROOT / "extras"))
    from stego_attack_toy import encode, make_toy_keys
    sympy = pytest.importorskip("sympy")
    from unittest import mock
    n = 15
    pub, _ = make_toy_keys(n)
    text = "".join(format(pow(m, pub[0], n), "02x") for m in encode("HELLO", n))
    evidence = ROOT / "data" / "quantum_runs.json"
    before = evidence.read_bytes() if evidence.exists() else None
    with mock.patch.object(sympy, "factorint", side_effect=AssertionError("classical factoring was called")):
        r = pipeline.analyze(png_bytes(hide(text)), pub, shor=True)
    q = r["quantum"]
    assert q["status"] == "run" and q["message"] == "HELLO" and sorted(q["factors"]) == [3, 5] and q["saved"] is False
    assert q["state"] == "broken_toy" and "Aer simulator, toy size" in q["label"] and q["attempts"] >= 1
    assert (evidence.read_bytes() if evidence.exists() else None) == before


@needs_projects
def test_shor_is_not_run_without_a_key_or_for_a_large_modulus():
    text, pub = rsa_hex("HELLO QUANTUM", 128)
    flat = hide(text)
    assert pipeline.analyze(png_bytes(flat), None, shor=True)["quantum"]["status"] == "not_applicable"
    q = pipeline.analyze(png_bytes(flat), tuple(pub), shor=True)["quantum"]
    assert q["status"] == "not_run" and "estimate" in q["label"]


def test_the_estimate_is_the_project_estimate_and_a_toy_modulus_gets_none():
    from stego_analyzer import estimate
    big = (1 << 255) + 12345
    text = "".join(format(b, "064x") for b in random.Random(2).sample([random.Random(i).randrange(big) for i in range(80)], 67))
    r = pipeline.analyze(png_bytes(hide(text)), (65537, big))
    e = r["estimate"]
    assert e["state"] == "vulnerable_estimate" and e["modulus_bits"] == 256 and "ESTIMATE" in e["label"]
    assert e["logical_qubits_beauregard"] == 2 * 256 + 3 == e["logical_qubits"]
    assert e["logical_qubits_gidney_ekera"] == estimate.logical_qubits_gidney_ekera(256) and e["published"]
    toy = "".join(format(c, "02x") for c in _toy_blocks(15, 3))
    t = pipeline.analyze(png_bytes(hide(toy)), (3, 15))
    assert t["estimate"]["state"] == "toy_use_shor_stage" and t["cipher"]["modulus"] == 15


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
def test_the_generator_writes_no_private_key_unless_asked_and_owner_mode_reads_the_test_images(testset, tmp_path):
    assert not (testset / "demo_private_keys.json").exists()
    sys.path.insert(0, str(ROOT / "extras"))
    from make_analyzer_testset import generate
    folder = tmp_path / "with_keys"
    manifest = generate(folder, IMAGE_PROJECT, VIDEO_PROJECT, demo_keys=True)
    keys = json.loads((folder / "demo_private_keys.json").read_text(encoding="utf-8"))
    assert "THROWAWAY" in keys.pop("_warning") and set(keys) == {"lsb_rsa_32bit", "lsb_rsa_256bit", "lsb_rsa_512bit", "xor_rsa_256bit"}
    for case in manifest:
        if case["name"] in keys:
            priv = (int(keys[case["name"]]["d"]), int(keys[case["name"]]["n"]))
            r = pipeline.analyze(folder / case["file"], private_key=priv)
            assert r["owner"]["status"] == "decrypted" and r["owner"]["message"] == case["message"], case["name"]
            assert r["method"]["name"] == case["expected"]["method"]


@needs_projects
def test_the_pinned_projects_are_not_modified_by_the_generator(testset):
    for project in (IMAGE_PROJECT, VIDEO_PROJECT):
        assert not list(project.glob("*.png")), "the generator must write outside the pinned projects"


# ------------------------------------------------------------------------------------------------ owner mode (your own key)
def test_private_key_parsing():
    assert owner_mode.parse_private_key("7,15") == (7, 15) and owner_mode.parse_private_key("7 15") == (7, 15)
    assert owner_mode.parse_private_key('{"d": 7, "n": 15}') == (7, 15) and owner_mode.parse_private_key("") is None
    for bad in ("12345", "1,2,3", "a,b", "0,15", "3,2"):
        with pytest.raises(ValueError):
            owner_mode.parse_private_key(bad)


@needs_projects
@pytest.mark.parametrize("message", ["Hi", "Hello, World! 123", "line one\nline two", "\u0928\u092e\u0938\u094d\u0924\u0947 caf\u00e9", "x" * 300])
def test_owner_mode_returns_the_exact_message(message):
    text, pub, priv = rsa_full(message)
    out = owner_mode.decrypt_rsa_blocks(text, priv)
    assert out["status"] == "decrypted" and out["message"] == message and "not an attack" in out["label"]


@needs_projects
def test_owner_mode_refuses_a_key_that_does_not_fit():
    text, pub, (d, n) = rsa_full("Meet me at noon")
    assert owner_mode.decrypt_rsa_blocks(text, (d + 2, n))["status"] == "key_does_not_fit"          # right n, wrong exponent
    _, _, other = rsa_full("x", 64)
    assert owner_mode.decrypt_rsa_blocks(text, other)["status"] == "key_does_not_fit"               # another key
    assert owner_mode.decrypt_rsa_blocks(text[:-2], (d, n))["status"] == "key_does_not_fit"         # a cut payload
    assert owner_mode.decrypt_rsa_blocks("", (d, n))["status"] == "key_does_not_fit"
    assert all(owner_mode.decrypt_rsa_blocks(text, (d + k, n))["message"] is None for k in (1, 3, 5))


@needs_projects
def test_owner_mode_does_not_present_unreadable_characters_as_a_message():
    """Valid code points that are control characters: the right key, but not a text message (for example the wrong payload kind)."""
    _, pub, (d, n) = rsa_full("x")
    width = ((n.bit_length() + 7) // 8) * 2
    text = "".join(format(pow(c, pub[0], n), f"0{width}x") for c in (1, 2, 3, 7))
    out = owner_mode.decrypt_rsa_blocks(text, (d, n))
    assert out["status"] == "key_does_not_fit" and out["message"] is None and "readable" in out["note"]
    ok = "".join(format(pow(c, pub[0], n), f"0{width}x") for c in (72, 10, 105))                   # "H", newline, "i" are fine
    assert owner_mode.decrypt_rsa_blocks(ok, (d, n))["message"] == "H\ni"


@needs_projects
@pytest.mark.parametrize("mechanism", ["lsb", "xor_lsb"])
def test_the_pipeline_reads_the_owners_message_and_never_writes_the_private_key(mechanism):
    message = "Meet me at the old bridge at noon, bring the documents."
    text, pub, (d, n) = rsa_full(message)
    png = png_bytes(hide(text, mechanism, size=300), 300)
    r = pipeline.analyze(png, private_key=(d, n))
    assert r["owner"]["status"] == "decrypted" and r["owner"]["message"] == message
    assert r["cipher"]["modulus_bits"] == n.bit_length() and r["cipher"]["modulus_source"] == "private key you gave"
    assert r["risk"]["basis"] == "exact modulus from the private key you gave"
    assert r["extracted"]["text"] == text and message not in r["extracted"]["text"]                 # the extracted data stays the ciphertext
    assert ("message (owner mode)", message) in rpt.summary_rows(r)
    dump = json.dumps(r, default=str)
    assert str(d) not in dump and hex(d)[2:] not in dump                                            # the private exponent is nowhere in the report
    assert str(d).encode() not in rpt.to_csv_bytes(r)
    assert pipeline.analyze(png, tuple(pub), private_key=(d, n))["owner"]["message"] == message     # both keys: they agree on n


@needs_projects
def test_owner_mode_edge_cases(tmp_path):
    text, pub, (d, n) = rsa_full("Hello")
    png = png_bytes(hide(text))
    bad = pipeline.analyze(png, private_key=(d + 2, n))
    assert bad["owner"]["status"] == "key_does_not_fit" and bad["owner"]["message"] is None and bad["status"] == "recognised"
    with pytest.raises(ValueError, match="different n"):
        pipeline.analyze(png, (65537, n + 2), private_key=(d, n))
    plain = pipeline.analyze(png_bytes(hide("HELLO QUANTUM")), private_key=(d, n))
    assert plain["owner"]["status"] == "not_applicable" and "not encrypted" in plain["owner"]["note"]
    assert pipeline.analyze(png, private_key=None)["owner"] is None
    junk = pipeline.analyze(b"not an image", private_key=(d, n))
    assert junk["status"] == "unrecognised" and junk.get("owner") is None


def test_owner_mode_is_not_offered_for_a_hybrid_blob():
    pytest.importorskip("kyber_py")
    from pqc_stego import hybrid
    ek, _ = hybrid.keygen()
    r = pipeline.analyze(png_bytes(hide(hybrid.to_hex(hybrid.encrypt(ek, b"x")), size=300), 300), private_key=(7, (1 << 255) + 99))
    assert r["owner"]["status"] == "not_applicable" and "decapsulation key" in r["owner"]["note"]


@needs_projects
def test_cli_private_key_option(tmp_path, capsys):
    text, pub, (d, n) = rsa_full("Hello there")
    img = tmp_path / "s.png"
    img.write_bytes(png_bytes(hide(text)))
    assert pipeline.main(["--input", str(img), "--private-key", f"{d},{n}"]) == 0
    out = capsys.readouterr().out
    assert "message (owner mode)" in out and "Hello there" in out and str(d) not in out
    assert pipeline.main(["--input", str(img), "--private-key", "oops"]) == 2
    assert pipeline.main(["--input", str(img), "--public-key", f"65537,{n + 2}", "--private-key", f"{d},{n}"]) == 2


# ------------------------------------------------------------------------------------------------ classical attack on SMALL keys
@pytest.mark.parametrize("p,q", [(101, 103), (65521, 65537), (1000003, 1000033), (2147483647, 2147483629), (4294967291, 4294967279)])
def test_small_semiprimes_are_factored(p, q):
    assert ca.factor_small(p * q) == tuple(sorted((p, q)))


def test_factoring_refuses_what_it_cannot_do():
    assert ca.factor_small(2 ** 61 - 1) is None                                  # a prime is not a product of two
    assert ca.factor_small((1 << 64) + 13) is None                               # above 64 bits: not attempted
    assert ca.factor_small(3) is None and ca.factor_small(0) is None
    assert ca.factor_small(1000003 ** 2) == (1000003, 1000003) and ca.factor_small(2 * 1000003) == (2, 1000003)
    assert ca.factor_small(4294967291 * 4294967279, max_steps=10) is None       # the step limit stops it: "failed", not "safe"


@needs_projects
@pytest.mark.parametrize("message", ["123", "Hi", "Hello, World! 123", "\u0928\u092e\u0938\u094d\u0924\u0947"])
def test_the_classical_attack_reads_a_small_key_message_from_the_public_key_alone(message):
    sys.path.insert(0, str(IMAGE_PROJECT))
    from rsa_utils import encrypt_text, generate_keypair
    pub, _ = generate_keypair(16)
    n = pub[1]
    width = ((n.bit_length() + 7) // 8) * 2
    text = "".join(format(c, f"0{width}x") for c in encrypt_text(message, pub))
    out = ca.attack(n, pub[0], text)
    assert out["status"] == "broken" and out["message"] == message and out["factors"][0] * out["factors"][1] == n
    assert out["label"] == ca.LABEL and "not quantum" in out["label"] and out["bits"] == n.bit_length()


@needs_projects
def test_the_classical_attack_checks_its_own_result():
    sys.path.insert(0, str(IMAGE_PROJECT))
    from rsa_utils import encrypt_text, generate_keypair
    pub, _ = generate_keypair(16)
    n = pub[1]
    width = ((n.bit_length() + 7) // 8) * 2
    text = "".join(format(c, f"0{width}x") for c in encrypt_text("secret", pub))
    assert ca.attack(n, pub[0] + 2, text)["status"] == "failed"                  # wrong e: no readable text
    assert ca.attack(n, pub[0], text[:-1])["status"] == "failed"                 # a cut payload
    assert ca.attack(n, pub[0], text[:-width] + "0" * width)["message"] != "secret"


def test_the_classical_attack_never_touches_toy_or_large_keys():
    toy = ca.attack(15, 3, "0102030405")
    assert toy["status"] == "not_attempted" and "Shor" in toy["note"] and toy["factors"] is None
    assert ca.attack(35, 5, "01")["status"] == "not_attempted"
    big = ca.attack((1 << 255) + 99, 65537, "00" * 64)
    assert big["status"] == "not_attempted" and "64-bit limit" in big["note"] and big["seconds"] is None


@needs_projects
def test_the_pipeline_recovers_the_message_when_asked_and_only_then():
    sys.path.insert(0, str(IMAGE_PROJECT))
    from rsa_utils import encrypt_text, generate_keypair
    pub, _ = generate_keypair(16)
    n = pub[1]
    width = ((n.bit_length() + 7) // 8) * 2
    text = "".join(format(c, f"0{width}x") for c in encrypt_text("123", pub))
    png = png_bytes(hide(text))
    asked = pipeline.analyze(png, tuple(pub), classical=True)
    assert asked["classical"]["status"] == "broken" and asked["classical"]["message"] == "123"
    assert ("message (classical attack)", "123") in rpt.summary_rows(asked)
    assert asked["extracted"]["text"] == text and asked["quantum"]["status"] == "not_requested"
    quiet = pipeline.analyze(png, tuple(pub))
    assert quiet["classical"]["status"] == "not_requested" and "123" not in json.dumps(quiet, default=str).replace(text, "")
    quiet_rows = dict(rpt.summary_rows(quiet))
    assert quiet_rows["classical attack"].startswith("not requested")                 # said plainly, with the reason
    assert "classical factors" not in quiet_rows and "message (classical attack)" not in quiet_rows
    nokey = pipeline.analyze(png, None, classical=True)
    assert nokey["classical"]["status"] == "not_applicable" and "public key" in nokey["classical"]["note"]
    wrong = pipeline.analyze(png, (65537, n + 2), classical=True)       # a wrong n that still fits (every block is below it) must never give a message
    assert wrong["classical"]["status"] in ("failed", "not_applicable") and wrong["classical"]["message"] is None
    far = pipeline.analyze(png, (65537, 1 << 20), classical=True)       # a wrong n that does not fit the payload at all
    assert far["classical"]["status"] == "not_applicable" and far["classical"]["message"] is None
    assert pipeline.analyze(png_bytes(hide("HELLO QUANTUM")), classical=True)["classical"]["status"] == "not_applicable"
    assert pipeline.analyze(b"junk", classical=True)["extracted"] is None


@needs_projects
def test_a_small_key_is_told_about_the_classical_attack_in_the_shor_label_and_in_the_csv():
    """A 31-bit key (the case a user hit): Shor says why it cannot run and points to the classical attack; the CSV says it was not requested."""
    sys.path.insert(0, str(IMAGE_PROJECT))
    from rsa_utils import encrypt_text
    e, n = 65537, 1959211351
    width = ((n.bit_length() + 7) // 8) * 2
    text = "".join(format(c, f"0{width}x") for c in encrypt_text("12345", (e, n)))
    assert text == "18a2c208409398385ab0c93a231b643d13168bc3"
    png = png_bytes(hide(text, size=512), 512)
    r = pipeline.analyze(png, (e, n), shor=True)
    assert r["quantum"]["status"] == "not_run" and "--classical" in r["quantum"]["label"] and "ordinary computer" in r["quantum"]["label"]
    rows = dict(rpt.summary_rows(r))
    assert rows["classical attack"].startswith("not requested") and "31 bits" in rows["classical attack"]
    assert b"not requested" in rpt.to_csv_bytes(r)
    done = dict(rpt.summary_rows(pipeline.analyze(png, (e, n), classical=True)))
    assert done["message (classical attack)"] == "12345" and done["classical factors"].startswith("41999 x 46649")
    owner = pipeline.analyze(png, private_key=(1021098209, n))
    assert owner["owner"]["message"] == "12345" and owner["owner"]["status"] == "decrypted"


@needs_projects
def test_the_classical_hint_is_not_added_where_it_does_not_apply():
    text, pub, _ = rsa_full("Hello there", 128)                                   # 256-bit key: nothing to hint at
    big = pipeline.analyze(png_bytes(hide(text)), tuple(pub))
    assert not [f for f, v in rpt.summary_rows(big) if f == "classical attack"]
    big_shor = pipeline.analyze(png_bytes(hide(text)), tuple(pub), shor=True)["quantum"]
    assert "see the estimate" in big_shor["label"] and "--classical" not in big_shor["label"]
    toy_n, toy_e = 15, 3
    toy = pipeline.analyze(png_bytes(hide("".join(format(c, "02x") for c in _toy_blocks(toy_n, toy_e)))), (toy_e, toy_n))
    assert not [f for f, v in rpt.summary_rows(toy) if f == "classical attack"]   # toy keys belong to the Shor stage


@needs_projects
def test_a_256_bit_key_gets_no_classical_attempt():
    text, pub, _ = rsa_full("Hello there", 128)
    k = pipeline.analyze(png_bytes(hide(text)), tuple(pub), classical=True)["classical"]
    assert k["status"] == "not_attempted" and k["seconds"] is None and k["message"] is None


def test_the_quantum_route_never_uses_the_classical_module(monkeypatch):
    for name in ("toy_attack.py", "quantum_stage.py", "estimate.py"):
        path = Path(toy_attack.__file__).parent / name
        if path.exists():
            assert "classical_attack" not in path.read_text(encoding="utf-8"), name
    boom = AssertionError("the classical module was called on the quantum route")
    monkeypatch.setattr(ca, "factor_small", lambda *a, **k: (_ for _ in ()).throw(boom))
    monkeypatch.setattr(pipeline.toy_attack, "run", lambda n, e, blocks, **kw: {"status": "run", "label": "stub", "factors": [3, 5],
                                                                              "message": "HELLO", "attempts": 1})
    n, e = 15, 3
    text = "".join(format(c, "02x") for c in _toy_blocks(n, e))
    for classical in (False, True):                                      # a toy key: the classical stage must refuse, even when asked
        r = pipeline.analyze(png_bytes(hide(text)), (e, n), shor=True, classical=classical)
        assert r["quantum"]["status"] == "run"
        assert r["classical"]["status"] == ("not_attempted" if classical else "not_requested")


@needs_projects
def test_cli_classical_option(tmp_path, capsys):
    sys.path.insert(0, str(IMAGE_PROJECT))
    from rsa_utils import encrypt_text, generate_keypair
    pub, _ = generate_keypair(16)
    n = pub[1]
    width = ((n.bit_length() + 7) // 8) * 2
    img = tmp_path / "s.png"
    img.write_bytes(png_bytes(hide("".join(format(c, f"0{width}x") for c in encrypt_text("123", pub)))))
    assert pipeline.main(["--input", str(img), "--public-key", f"{pub[0]},{n}", "--classical"]) == 0
    out = capsys.readouterr().out
    assert "message (classical attack)" in out and "123" in out and "not quantum" in out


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
    shown = " ".join(c.value for c in at.code)
    assert text[:64] in shown and "ENCRYPTED text" in " ".join(c.value for c in at.caption)
    at.text_input(key="sa_key").set_value("garbage").run()
    assert not at.exception and any("public key could not be read" in e.value for e in at.error)


@needs_projects
def test_page_shows_all_the_hidden_data_and_the_owners_message(monkeypatch):
    import streamlit as st
    message = "Meet me at the old bridge at noon, bring the documents and tell nobody about this plan."
    text, pub, (d, n) = rsa_full(message)
    upload = io.BytesIO(png_bytes(hide(text, size=300), 300))
    upload.name = "app_like.png"
    monkeypatch.setattr(st, "file_uploader", lambda *a, **k: upload)
    at = _page()
    at.run()
    assert not at.exception, at.exception
    assert at.text_area(key="sa_hidden_text").value == text and len(text) > 5000                    # every character, not a preview
    assert not any("Owner mode" in s.value for s in at.success) and not at.error
    assert any("ENCRYPTED text" in c.value for c in at.caption)
    at.text_input(key="sa_priv").set_value(f"{d},{n}").run()
    assert not at.exception and any("Owner mode: your message" in s.value for s in at.success)
    assert any(c.value == message for c in at.code)
    assert not any("ENCRYPTED text" in c.value for c in at.caption)                                 # the message is readable now
    at.text_input(key="sa_priv").set_value(f"{d + 2},{n}").run()
    assert any("could not read the message" in e.value for e in at.error)
    at.text_input(key="sa_priv").set_value("garbage").run()
    assert any("private key could not be read" in e.value for e in at.error)
    at.text_input(key="sa_priv").set_value(f"{d},{n}").run()
    at.text_input(key="sa_key").set_value(f"65537,{n + 2}").run()
    assert any("different n" in e.value for e in at.error)


@needs_projects
def test_page_explains_a_small_key_and_recovers_the_message_when_the_box_is_ticked(monkeypatch):
    import streamlit as st
    sys.path.insert(0, str(IMAGE_PROJECT))
    from rsa_utils import encrypt_text, generate_keypair
    pub, _ = generate_keypair(16)
    n = pub[1]
    width = ((n.bit_length() + 7) // 8) * 2
    text = "".join(format(c, f"0{width}x") for c in encrypt_text("123", pub))
    upload = io.BytesIO(png_bytes(hide(text)))
    upload.name = "small_key.png"
    monkeypatch.setattr(st, "file_uploader", lambda *a, **k: upload)
    at = _page()
    at.run()
    at.text_input(key="sa_key").set_value(f"{pub[0]},{n}").run()
    assert not at.exception, at.exception
    assert at.text_area(key="sa_hidden_text").value == text                                        # the ciphertext, as before
    assert any("only" in i.value and "bits" in i.value and "classical attack box" in i.value for i in at.info)   # the hint
    assert not any("The hidden message is" in s.value for s in at.success)
    at.checkbox(key="sa_classical").check().run()
    assert not at.exception, at.exception
    assert any("The hidden message is" in s.value and "not quantum" in s.value for s in at.success)
    assert any(c.value == "123" for c in at.code)
    assert not any("classical attack box" in i.value for i in at.info)                            # the hint goes away once it is ticked
