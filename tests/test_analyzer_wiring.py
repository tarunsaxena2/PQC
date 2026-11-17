"""The analyzer pipeline, wired: one Shor route (quantum_stage), one estimate (estimate.py), key-free reading (keyless.py)."""
import io
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from pqc_stego import hybrid  # noqa: E402
from stego_analyzer import estimate, pipeline, quantum_stage, report as rpt, toy_attack  # noqa: E402
from tests.test_keyless import TOY_LIMIT, fake_shor, make  # noqa: E402
from tests.test_stego_analyzer import _page, hide, png_bytes  # noqa: E402

MESSAGE = "Attack at dawn!"


def image_for(msg, n, e=None):
    blocks, width, e = make(msg, n, e)
    return png_bytes(hide("".join(format(b, "0%dx" % width) for b in blocks))), e


@pytest.fixture()
def fast_shor(monkeypatch):
    """The real Shor circuit takes 20 s to a minute; fast tests swap quantum_stage.attack_toy_rsa for a stand-in with the same result shape."""
    calls = []

    def fake(n, e, ciphertext, **kwargs):
        calls.append((n, e, ciphertext, kwargs))
        for nn, p, q in __import__("stego_analyzer.keyless", fromlist=["x"])._semiprimes(n - 1, n):
            if nn == n:
                break
        d = pow(e, -1, (p - 1) * (q - 1))
        return {"state": quantum_stage.BROKEN, "label": quantum_stage.LABEL, "n": n, "e": e, "ciphertext": ciphertext,
                "factors": [p, q], "private_exponent": d, "plaintext": pow(ciphertext, d, n), "note": "",
                "attempts": [{"a": 2, "success_rate": 0.5}], "evidence_ids": ["fake-1"]}

    monkeypatch.setattr(quantum_stage, "attack_toy_rsa", fake)
    return calls


# ---- one Shor route ---------------------------------------------------------------------------------------------
def test_there_is_one_shor_route_and_it_is_the_gate_level_stage():
    for module in (toy_attack, pipeline):
        text = Path(module.__file__).read_text(encoding="utf-8")
        assert "q1_shor" not in text and "run_q1" not in text
    assert not hasattr(toy_attack, "factor_with_shor")
    assert toy_attack.MAX_TOY_N == quantum_stage.MAX_TOY_N


def test_a_toy_key_goes_through_attack_toy_rsa_once_for_all_blocks(fast_shor):
    from tests.test_stego_analyzer import _toy_blocks
    text = "".join(format(c, "02x") for c in _toy_blocks(15, 3))
    r = pipeline.analyze(png_bytes(hide(text)), (3, 15), shor=True)
    assert r["quantum"]["status"] == "run" and r["quantum"]["message"] == "HELLO"
    assert r["quantum"]["factors"] == [3, 5] and r["quantum"]["record_ids"] == ["fake-1"] and r["quantum"]["saved"] is False
    assert len(fast_shor) == 1 and fast_shor[0][3]["save_to"] is None and fast_shor[0][3]["max_bases"] == 3
    assert r["keyless"] is None                                  # the key fits: no key-free search


def test_evidence_is_saved_only_when_asked(fast_shor):
    from tests.test_stego_analyzer import _toy_blocks
    text = "".join(format(c, "02x") for c in _toy_blocks(15, 3))
    pipeline.analyze(png_bytes(hide(text)), (3, 15), shor=True, save_evidence=True)
    assert fast_shor[0][3]["save_to"] == toy_attack.RUNS_PATH


# ---- the estimate ------------------------------------------------------------------------------------------------
def test_the_report_estimate_comes_from_estimate_py():
    data, _ = image_for(MESSAGE, 64507)
    r = pipeline.analyze(data, None)
    e = r["estimate"]
    assert e["modulus_bits"] == 16 and e["source"] == "stego_analyzer/estimate.py"
    full = estimate.estimate_shor(16)
    assert e["logical_qubits"] == full["logical_qubits_beauregard"] == 35
    assert e["logical_qubits_gidney_ekera"] == full["logical_qubits_gidney_ekera"]


# ---- key-free reading in the pipeline ------------------------------------------------------------------------------
@pytest.mark.parametrize("n", [21, 143, 64507])
def test_an_image_with_no_key_gives_its_message(n):
    data, _ = image_for("HELLO QUANTUM" if n == 21 else MESSAGE, n)
    r = pipeline.analyze(data, None)
    kl = r["keyless"]
    assert kl["status"] == "recovered" and kl["message"] == ("HELLO QUANTUM" if n == 21 else MESSAGE)
    assert kl["label"].endswith("(NOT a quantum result)") and kl["candidates"][0]["n"] == n
    assert r["quantum"]["status"] == "not_requested"


def test_a_wrong_key_does_not_stop_the_key_free_reading():
    data, _ = image_for(MESSAGE, 143)
    r = pipeline.analyze(data, (3, 15))                          # blocks go above 15, so the key does not fit
    assert r["cipher"]["key_matches"] is False and r["keyless"]["message"] == MESSAGE


def test_keyless_can_be_turned_off():
    data, _ = image_for(MESSAGE, 143)
    assert pipeline.analyze(data, None, keyless=False)["keyless"] is None


def test_a_toy_modulus_found_without_the_key_is_confirmed_by_shor(fast_shor):
    data, _ = image_for("HELLO QUANTUM", 21)
    r = pipeline.analyze(data, None, shor=True)
    qc = r["keyless"]["quantum_confirmation"]
    assert r["keyless"]["message"] == "HELLO QUANTUM" and qc["confirmed"] is True and qc["factors"] == [3, 7]
    assert len(fast_shor) == 1 and fast_shor[0][0] == 21
    rows = dict(rpt.summary_rows(r))
    assert rows["Shor confirmation"].startswith("confirmed, factors 3 x 7") and "Aer simulator, toy size" in rows["Shor confirmation"]


def test_shor_is_not_called_for_a_bigger_modulus_found_without_the_key(fast_shor):
    data, _ = image_for(MESSAGE, 143)
    r = pipeline.analyze(data, None, shor=True)
    assert r["keyless"]["message"] == MESSAGE and r["keyless"]["quantum_confirmation"] is None and not fast_shor


def test_ml_kem_and_plain_text_are_not_searched():
    ek, _dk = hybrid.keygen()
    blob = hybrid.to_hex(hybrid.encrypt(ek, b"secret"))
    r = pipeline.analyze(png_bytes(hide(blob)), None)
    assert r["cipher"]["kind"] == "mlkem_hybrid" and r["keyless"] is None
    assert pipeline.analyze(png_bytes(hide("just some words")), None)["keyless"] is None


# ---- the report and the page ---------------------------------------------------------------------------------------
def test_the_message_is_in_the_rows_the_csv_and_the_pdf():
    data, _ = image_for(MESSAGE, 143)
    r = pipeline.analyze(data, None)
    rows = dict(rpt.summary_rows(r))
    assert rows["message read without the key"] == MESSAGE and "n = 143 = 11 x 13" in rows["key found by the search"]
    assert MESSAGE in rpt.to_csv_bytes(r).decode("utf-8-sig")
    assert rpt.to_pdf_bytes(r).startswith(b"%PDF")


def test_a_message_that_looks_like_a_spreadsheet_formula_is_escaped_in_the_csv():
    data, _ = image_for(MESSAGE, 143)
    r = pipeline.analyze(data, None)
    r["keyless"]["message"] = "=HYPERLINK(\"http://x\",\"y\")"
    assert "'=HYPERLINK" in rpt.to_csv_bytes(r).decode("utf-8-sig")


def test_a_guess_is_labelled_as_a_guess():
    data, _ = image_for("qzx kjv wqp# zz", 143)             # not English: other readable texts fit too
    r = pipeline.analyze(data, None)
    assert r["keyless"]["status"] == "ambiguous"
    assert "best guess without the key" in dict(rpt.summary_rows(r))


def test_the_page_shows_the_message_read_without_the_key(monkeypatch):
    import streamlit as st
    data, _ = image_for(MESSAGE, 143)
    upload = io.BytesIO(data)
    upload.name = "stego.png"
    monkeypatch.setattr(st, "file_uploader", lambda *a, **k: upload)
    at = _page().run()
    assert not at.exception, at.exception
    assert any("read without the key" in s.value and MESSAGE in s.value and "NOT a quantum result" in s.value for s in at.success)


@pytest.mark.slow
def test_real_shor_confirms_a_key_found_from_the_image_alone():
    pytest.importorskip("qiskit_aer")
    data, _ = image_for("HELLO QUANTUM", 15)
    r = pipeline.analyze(data, None, shor=True)
    assert r["keyless"]["message"] == "HELLO QUANTUM" and r["keyless"]["quantum_confirmation"]["confirmed"] is True
