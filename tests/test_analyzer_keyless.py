"""Key-free reading of RSA blocks (stego_analyzer/keyless.py), through the full pipeline and on the dashboard page.

Covers what tests/test_stego_analyzer.py does not: there, every RSA image is given its own public key. Here the key is
withheld (or wrong), so the pipeline must fall back to keyless.recover_hex() - and, with --shor, confirm a toy key it finds.
"""
import io
import sys
from math import gcd
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from stego_analyzer import keyless as kl  # noqa: E402
from stego_analyzer import pipeline, quantum_stage, report as rpt  # noqa: E402
from tests.test_stego_analyzer import hide, png_bytes  # noqa: E402

pytest.importorskip("streamlit")


def toy_blocks(n, e, text="HELLO"):
    return [pow(ch // n if i % 2 == 0 else ch % n, e, n) for ch in map(ord, text) for i in (0, 1)]


def bigger_blocks(n, text):
    """(blocks, e) for the given semiprime n, one block per character (the real-size layout)."""
    p = q = None
    for cand, pp, qq in kl._semiprimes(n - 1, n):
        if cand == n:
            p, q = pp, qq
            break
    assert p is not None, f"{n} is not an odd semiprime with distinct primes"
    e = next(x for x in range(3, (p - 1) * (q - 1)) if gcd(x, (p - 1) * (q - 1)) == 1)
    return [pow(ord(c), e, n) for c in text], e


def hex_of(blocks, n):
    width = ((n.bit_length() + 7) // 8) * 2
    return "".join(format(c, f"0{width}x") for c in blocks)


@pytest.fixture()
def fake_shor(monkeypatch):
    """The real Shor circuit is slow; swap it for a stand-in with the same result shape."""
    calls = []

    def fake(n, e, ciphertext, **kw):
        calls.append((n, e, ciphertext, kw))
        for cand, p, q in kl._semiprimes(n - 1, n):
            if cand == n:
                break
        d = pow(e, -1, (p - 1) * (q - 1))
        return {"state": quantum_stage.BROKEN, "label": quantum_stage.LABEL, "factors": [p, q], "private_exponent": d,
                "attempts": [{"a": 2, "success_rate": 0.5}], "evidence_ids": ["fake-1"], "note": ""}

    monkeypatch.setattr(quantum_stage, "attack_toy_rsa", fake)
    return calls


def test_an_image_with_no_key_still_gives_its_message():
    n = 64507
    blocks, _e = bigger_blocks(n, "Attack at dawn!")
    r = pipeline.analyze(png_bytes(hide(hex_of(blocks, n))), None)
    k = r["keyless"]
    assert k["status"] == "recovered" and k["message"] == "Attack at dawn!"
    assert k["label"].endswith("(NOT a quantum result)") and k["candidates"][0]["n"] == n
    assert r["quantum"]["status"] == "not_requested"                        # Shor was not requested


def test_a_wrong_key_does_not_stop_the_key_free_reading():
    n = 64507
    blocks, _e = bigger_blocks(n, "Attack at dawn!")
    r = pipeline.analyze(png_bytes(hide(hex_of(blocks, n))), (3, 15))       # the wrong n entirely: never fits
    assert r["cipher"]["key_matches"] is False and r["keyless"]["message"] == "Attack at dawn!"


def test_keyless_is_off_when_the_key_fits():
    n = 64507
    blocks, e = bigger_blocks(n, "x")
    assert pipeline.analyze(png_bytes(hide(hex_of(blocks, n))), (e, n))["keyless"] is None


def test_keyless_can_be_turned_off():
    n = 64507
    blocks, _e = bigger_blocks(n, "Attack at dawn!")
    assert pipeline.analyze(png_bytes(hide(hex_of(blocks, n))), None, keyless=False)["keyless"] is None


def test_a_toy_modulus_found_without_the_key_is_confirmed_by_shor(fake_shor):
    text = "".join(format(c, "02x") for c in toy_blocks(21, 5, "HELLO QUANTUM"))
    r = pipeline.analyze(png_bytes(hide(text)), None, shor=True)
    qc = r["keyless"]["quantum_confirmation"]
    assert r["keyless"]["message"] == "HELLO QUANTUM" and qc["confirmed"] is True and sorted(qc["factors"]) == [3, 7]
    assert len(fake_shor) == 1


def test_shor_is_not_called_for_a_bigger_modulus_found_without_the_key(fake_shor):
    n = 64507
    blocks, _e = bigger_blocks(n, "Attack at dawn!")
    r = pipeline.analyze(png_bytes(hide(hex_of(blocks, n))), None, shor=True)
    assert r["keyless"]["message"] == "Attack at dawn!" and r["keyless"]["quantum_confirmation"] is None and not fake_shor


def test_ml_kem_and_plain_text_are_never_given_to_the_keyless_search():
    pytest.importorskip("kyber_py")
    from pqc_stego import hybrid
    ek, _ = hybrid.keygen()
    r = pipeline.analyze(png_bytes(hide(hybrid.to_hex(hybrid.encrypt(ek, b"secret")), size=300), 300), None)
    assert r["cipher"]["kind"] == "mlkem_hybrid" and r["keyless"] is None
    assert pipeline.analyze(png_bytes(hide("just some words")), None)["keyless"] is None


def test_the_message_is_in_the_csv_and_the_pdf():
    n = 64507
    blocks, _e = bigger_blocks(n, "Attack at dawn!")
    r = pipeline.analyze(png_bytes(hide(hex_of(blocks, n))), None)
    rows = dict(rpt.summary_rows(r))
    assert rows["message read without the key"] == "Attack at dawn!" and f"n = {n}" in rows["key found by the search"]
    assert b"Attack at dawn" in rpt.to_csv_bytes(r) and rpt.to_pdf_bytes(r).startswith(b"%PDF-")


def test_a_guess_is_marked_as_a_guess():
    n = 143
    blocks, _e = bigger_blocks(n, "qzx kjv wqp# zz")                        # not English: other readable texts fit too
    r = pipeline.analyze(png_bytes(hide(hex_of(blocks, n))), None)
    assert r["keyless"]["status"] == "ambiguous"
    rows = dict(rpt.summary_rows(r))
    assert "best guess without the key" in rows


def test_the_page_shows_the_message_read_without_the_key(monkeypatch):
    import streamlit as st
    from streamlit.testing.v1 import AppTest
    from tests import APPTEST_TIMEOUT

    n = 64507
    blocks, _e = bigger_blocks(n, "Attack at dawn!")
    upload = io.BytesIO(png_bytes(hide(hex_of(blocks, n))))
    upload.name = "stego.png"
    monkeypatch.setattr(st, "file_uploader", lambda *a, **k: upload)
    at = AppTest.from_file(str(ROOT / "src" / "pqcweb" / "page_analyzer.py"), default_timeout=APPTEST_TIMEOUT).run()
    assert not at.exception, at.exception
    assert any("Message read without the key" in s.value and "Attack at dawn!" in s.value for s in at.success)
