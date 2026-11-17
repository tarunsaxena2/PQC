"""Key-free reading of tiny textbook-RSA blocks (stego_analyzer/keyless.py)."""
import sys
from math import gcd
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from stego_analyzer import keyless as K  # noqa: E402

TOY_LIMIT = 35


def hex_width(n):
    return ((n.bit_length() + 7) // 8) * 2


def make(msg, n, e=None):
    """Blocks as the image project writes them: layout A (n above 127) or layout B (n below 128). Returns blocks, width, e."""
    for nn, p, q in K._semiprimes(n - 1, n):
        if nn == n:
            break
    phi = (p - 1) * (q - 1)
    e = e or next(x for x in range(3, phi) if gcd(x, phi) == 1)
    values = [ord(c) for c in msg] if n >= 128 else [d for c in msg for d in (ord(c) // n, ord(c) % n)]
    return [pow(v, e, n) for v in values], hex_width(n), e


MODULI = [15, 21, 33, 35, 51, 77, 91, 143, 187, 221, 247, 64507]
LONG = ["HELLO QUANTUM", "meet at noon", "Attack at dawn!", "The key is under the mat", "RSA is broken", "hello world"]


@pytest.mark.parametrize("n", MODULI)
@pytest.mark.parametrize("msg", LONG)
def test_readable_messages_are_recovered_without_the_key(n, msg):
    blocks, width, _ = make(msg, n)
    r = K.recover(blocks, width)
    assert r["status"] == "recovered" and r["message"] == msg
    assert r["label"].endswith("(NOT a quantum result)")


@pytest.mark.parametrize("msg", ["HELLO", "secret", "test"])
def test_short_words_are_found_through_the_word_list(msg):
    for n in (15, 21, 143, 64507):
        blocks, width, _ = make(msg, n)
        assert K.recover(blocks, width)["message"] == msg


def test_a_very_short_message_is_a_guess_and_says_so():
    blocks, width, _ = make("OK", 143)
    r = K.recover(blocks, width)
    assert r["status"] == "ambiguous"                         # two characters cannot be settled: many texts fit
    assert any("best guess" in note for note in r["notes"])


GIBBERISH = ["xK9#qz", "jjkk qqxx zzvv wwpp", "qzx kjv wqp# zz", "Zq!7Kp#xW9&m", "aaaa bbbb cccc dddd"]


@pytest.mark.parametrize("n", [15, 21, 143, 247, 64507])
@pytest.mark.parametrize("msg", GIBBERISH)
def test_text_that_is_not_english_is_never_called_recovered_when_wrong(n, msg):
    blocks, width, _ = make(msg, n)
    r = K.recover(blocks, width)
    assert r["status"] != "recovered" or r["message"] == msg


def test_repeated_letters_in_a_wrong_key_do_not_pass_as_a_clear_result():
    """Regression: for n = 143 'jjkk qqxx zzvv wwpp' once came back as 'PP99WEEUUWrrhhWXXpp', marked recovered."""
    blocks, width, _ = make("jjkk qqxx zzvv wwpp", 143)
    r = K.recover(blocks, width)
    assert r["status"] == "ambiguous" and r["message"] == "jjkk qqxx zzvv wwpp"
    assert K.odd_case_share("PP99WEEUUWrrhhWXXpp") > 0.5 and K.odd_case_share("Attack at dawn! HELLO World") == 0


def test_the_16_bit_search_also_finds_the_public_exponent():
    blocks, width, e = make("The key is under the mat", 64507, e=65537)
    r = K.recover(blocks, width)
    top = r["candidates"][0]
    assert top["n"] == 64507 and top["e"] == 65537 and top["e_known"] and (top["p"], top["q"]) == (251, 257)


def test_the_8_bit_search_returns_an_equivalent_exponent():
    blocks, width, _ = make("meet at noon", 143)
    top = K.recover(blocks, width)["candidates"][0]
    assert top["n"] == 143 and not top["e_known"] and pow(pow(5, top["e"], 143), top["d"], 143) == 5


def test_a_wider_block_means_a_bigger_modulus_and_is_refused():
    r = K.recover([1, 2, 3], 6)
    assert r["status"] == "not_applicable" and "more than 16 bits" in r["notes"][0]
    assert K.recover([], 2)["status"] == "not_applicable"
    assert K.recover([300], 2)["status"] == "not_applicable"


def test_blocks_that_are_not_rsa_text_are_not_found():
    import random
    rng = random.Random(4)
    blocks = [rng.randrange(0, 256) for _ in range(60)]
    r = K.recover(blocks, 2)
    assert r["status"] in ("not_found", "ambiguous") and (r["message"] is None or r["status"] == "ambiguous")


def test_a_hex_payload_picks_the_right_block_width():
    blocks, width, _ = make("Attack at dawn!", 143)
    hex_text = "".join(format(b, "0%dx" % width) for b in blocks)
    r = K.recover_hex(hex_text)
    assert r["message"] == "Attack at dawn!" and r["width_hex"] == 2
    blocks4, w4, _ = make("Attack at dawn!", 64507)
    r4 = K.recover_hex("".join(format(b, "0%dx" % w4) for b in blocks4))
    assert r4["message"] == "Attack at dawn!" and r4["width_hex"] == 4
    assert K.recover_hex("abc")["status"] == "not_applicable"


def test_the_time_budget_stops_a_long_search():
    blocks, width, _ = make("hello world", 64507)
    blocks = [min(b, 300) for b in blocks]                     # small blocks keep every 16-bit modulus a candidate
    r = K.recover(blocks, 4, time_budget=0.2)
    assert any("Time budget" in n for n in r["notes"])


def test_english_scores_above_gibberish_and_words_help():
    assert K.text_score("meet at noon") > K.text_score("q#Zx9;Kp")
    assert K.text_score("HELLO") > K.text_score("QXZKP")
    assert K.word_share("hello world") > 0.9 and K.word_share("zzzz") == 0.0


# ---- the optional Shor confirmation --------------------------------------------------------------------------------
def fake_shor(n, e, ciphertext):
    for nn, p, q in K._semiprimes(n - 1, n):
        if nn == n:
            break
    d = pow(e, -1, (p - 1) * (q - 1))
    return {"state": "broken_toy", "label": "Aer simulator, toy size", "factors": [p, q], "private_exponent": d, "evidence_ids": ["fake-1"]}


def test_a_toy_modulus_is_confirmed_by_the_shor_stage():
    blocks, width, _ = make("HELLO QUANTUM", 21)
    r = K.recover(blocks, width, shor=fake_shor, toy_limit=TOY_LIMIT)
    assert r["message"] == "HELLO QUANTUM" and r["quantum_confirmation"]["confirmed"] is True
    assert r["quantum_confirmation"]["factors"] == [3, 7] and r["quantum_confirmation"]["label"] == "Aer simulator, toy size"


def test_shor_is_not_called_above_the_toy_limit():
    blocks, width, _ = make("HELLO QUANTUM", 143)
    r = K.recover(blocks, width, shor=lambda *a: pytest.fail("Shor must not run for n = 143"), toy_limit=TOY_LIMIT)
    assert r["message"] == "HELLO QUANTUM" and r["quantum_confirmation"] is None


def test_a_failed_shor_run_does_not_confirm():
    blocks, width, _ = make("HELLO QUANTUM", 21)
    r = K.recover(blocks, width, shor=lambda n, e, c: {"state": "toy_no_factors", "private_exponent": None}, toy_limit=TOY_LIMIT)
    assert r["message"] == "HELLO QUANTUM" and r["quantum_confirmation"]["confirmed"] is False


@pytest.mark.slow
def test_the_real_shor_circuit_confirms_a_key_found_without_the_key():
    pytest.importorskip("qiskit_aer")
    from stego_analyzer import quantum_stage
    blocks, width, _ = make("HELLO QUANTUM", 15)
    r = K.recover(blocks, width, shor=quantum_stage.attack_toy_rsa, toy_limit=quantum_stage.MAX_TOY_N)
    assert r["message"] == "HELLO QUANTUM" and r["quantum_confirmation"]["confirmed"] is True
