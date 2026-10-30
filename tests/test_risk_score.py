"""Tests for src/risk_score.py: one group per factor, the formulas, and the worked values of plan v3 section 4."""
import copy
import json

import pytest

from src import risk_score as rs
from src.risk_score import (band, f1, f2, f3, f4, f5, f5_eff, f6, f6_eff, grover_effective_bits, load_weights,
                            logical_qubits, score_layer, score_over_z, score_project, validate_weights)

# assumptions behind the worked reference values of the plan: X = 5, Y = 2, Z = 10
PLAN = {"X": 5, "Y": 2, "Z": 10}
RSA = {"f1_kind": "shor", "f6_kind": "keyless"}


def rsa(bits, f4_level):
    return {**RSA, "modulus_bits": bits, "f4_level": f4_level}


MLKEM = {"f1_kind": "nist_pqc", "f4_level": "aead_or_oaep", "f6_kind": "keyless"}


# ----------------------------------------------------------------------------- weights file
def test_weights_file_loads_and_is_valid():
    w = load_weights()
    assert w["version"] == "v1.0" and w["quantum"] == {"F1": 0.5, "F2": 0.25, "F5": 0.25}
    assert w["classical"] == {"F3": 0.4, "F4": 0.3, "F6": 0.3} and w["overall"] == {"quantum": 0.6, "classical": 0.4}


@pytest.mark.parametrize("group", ["quantum", "classical", "overall", "project"])
def test_weights_that_do_not_add_up_to_one_are_rejected(group):
    w = copy.deepcopy(load_weights())
    first = next(iter(w[group]))
    w[group][first] += 0.05
    with pytest.raises(ValueError):
        validate_weights(w)


def test_bad_band_order_and_out_of_range_scores_are_rejected():
    w = copy.deepcopy(load_weights())
    w["bands"] = [[25, "Low"], [50, "High"], [0, "x"]]
    with pytest.raises(ValueError):
        validate_weights(w)
    w = copy.deepcopy(load_weights())
    w["f4"]["aead_or_oaep"] = 150
    with pytest.raises(ValueError):
        validate_weights(w)


def test_a_custom_weights_file_is_used(tmp_path):
    w = copy.deepcopy(load_weights())
    w["f6"]["keyless"] = 50
    path = tmp_path / "w.json"
    path.write_text(json.dumps(w), encoding="utf-8")
    assert f6("keyless", load_weights(path)) == 50 and f6("keyless") == 100


# ----------------------------------------------------------------------------- F1
def test_f1_values():
    assert f1("shor") == 100 and f1("nist_pqc") == 5


@pytest.mark.parametrize("bits,expected", [(256, 10), (128, 10), (127, 30), (112, 30), (111, 60), (64, 60)])
def test_f1_grover_bands(bits, expected):
    assert f1("grover", bits) == expected


def test_f1_grover_effective_bits_is_half_the_key():
    assert grover_effective_bits(256) == 128 and grover_effective_bits(128) == 64


def test_f1_rejects_bad_input():
    with pytest.raises(ValueError):
        f1("grover")
    with pytest.raises(ValueError):
        f1("magic")


# ----------------------------------------------------------------------------- F2
def test_logical_qubits_is_2n_plus_3():
    assert logical_qubits(512) == 1027 and logical_qubits(2048) == 4099


@pytest.mark.parametrize("bits,expected", [(512, 66.28), (1024, 56.27), (2048, 46.24)])
def test_f2_values(bits, expected):
    assert f2(bits) == pytest.approx(expected, abs=0.01)


def test_f2_is_limited_to_20_and_100():
    assert f2(8) == 100 and f2(16384) == 20


def test_f2_never_rises_with_key_size():
    values = [f2(n) for n in (8, 64, 256, 512, 1024, 2048, 3072, 4096, 16384)]
    assert values == sorted(values, reverse=True)


# ----------------------------------------------------------------------------- F3
@pytest.mark.parametrize("bits,expected", [(8, 100), (256, 100), (512, 100), (513, 80), (1023, 80),
                                            (1024, 50), (2047, 50), (2048, 10), (4096, 10)])
def test_f3_bands(bits, expected):
    assert f3(bits) == expected


# ----------------------------------------------------------------------------- F4
@pytest.mark.parametrize("level,expected", [("no_padding_deterministic", 100),
                                             ("deterministic_framing_or_key_check_oracle", 80),
                                             ("padding_without_aead", 40), ("aead_or_oaep", 5)])
def test_f4_levels(level, expected):
    assert f4(level) == expected


def test_f4_unknown_level_is_rejected():
    with pytest.raises(ValueError):
        f4("some padding")


# ----------------------------------------------------------------------------- F5
def test_f5_mosca():
    assert f5(5, 2, 10) == pytest.approx(70.0) and f5(5, 2, 20) == pytest.approx(35.0)


def test_f5_is_limited_to_100():
    assert f5(5, 2, 5) == 100.0 and f5(30, 30, 5) == 100.0


def test_f5_rejects_bad_input():
    with pytest.raises(ValueError):
        f5(5, 2, 0)
    with pytest.raises(ValueError):
        f5(-1, 2, 10)


def test_f5_is_gated_by_f1():
    assert f5_eff(70, 100) == 70 and f5_eff(70, 5) == pytest.approx(3.5) and f5_eff(70, 0) == 0


# ----------------------------------------------------------------------------- F6
def test_f6_values():
    assert f6("keyless") == 100 and f6("keyed_bypassable") == 90 and f6("keyed_not_bypassable") == 30


def test_f6_unknown_kind_is_rejected():
    with pytest.raises(ValueError):
        f6("public")


def test_f6_eff_uses_the_layer_weakness():
    assert f6_eff(100, 50, 100) == 100          # no padding: full exposure counts
    assert f6_eff(100, 10, 5) == pytest.approx(10)
    assert f6_eff(90, 100, 5) == pytest.approx(90)


def test_f6_eff_without_f3_uses_f4_alone():
    assert f6_eff(100, None, 5) == pytest.approx(5)


# ----------------------------------------------------------------------------- worked values of plan v3, section 4
@pytest.mark.parametrize("layer,expected", [
    (rsa(512, "no_padding_deterministic"), (84.1, 100.0, 90.4)),
    (rsa(1024, "no_padding_deterministic"), (81.6, 80.0, 80.9)),
    (rsa(2048, "aead_or_oaep"), (79.1, 8.5, 50.8)),
    (MLKEM, (4.5, 5.0, 4.7)),
])
def test_worked_reference_values(layer, expected):
    s = score_layer(layer, PLAN)
    assert (round(s["quantum"], 1), round(s["classical"], 1), round(s["overall"], 1)) == expected


def test_default_assumptions_reproduce_the_worked_values_too():
    s = score_layer(rsa(512, "no_padding_deterministic"))
    assert round(s["overall"], 1) == 90.4


def test_rsa2048_with_oaep_is_still_high_and_mlkem_is_low():
    assert score_layer(rsa(2048, "aead_or_oaep"), PLAN)["band"] == "High"
    assert score_layer(MLKEM, PLAN)["band"] == "Low"


def test_factors_of_the_mlkem_layer():
    f = score_layer(MLKEM, PLAN)["factors"]
    assert f["F2"] is None and f["F3"] is None
    assert f["F5_eff"] == pytest.approx(3.5) and f["F6_eff"] == pytest.approx(5.0)


# ----------------------------------------------------------------------------- reference order and monotonic behaviour
def test_reference_order():
    scores = [score_layer(layer, PLAN)["overall"] for layer in (
        rsa(512, "no_padding_deterministic"), rsa(1024, "no_padding_deterministic"),
        rsa(2048, "aead_or_oaep"), MLKEM)]
    assert scores == sorted(scores, reverse=True) and len(set(scores)) == 4


@pytest.mark.parametrize("level", ["no_padding_deterministic", "padding_without_aead", "aead_or_oaep"])
def test_a_bigger_key_never_raises_the_score(level):
    values = [score_layer(rsa(n, level), PLAN)["overall"] for n in (8, 128, 256, 512, 513, 1024, 2048, 3072, 4096)]
    assert values == sorted(values, reverse=True)


@pytest.mark.parametrize("bits", [8, 256, 512, 1024, 2048, 4096])
def test_adding_padding_never_raises_the_score(bits):
    order = ["no_padding_deterministic", "deterministic_framing_or_key_check_oracle", "padding_without_aead",
             "aead_or_oaep"]
    values = [score_layer(rsa(bits, lvl), PLAN)["overall"] for lvl in order]
    assert values == sorted(values, reverse=True)


def test_exposure_alone_cannot_push_a_strong_layer_up():
    keyless = score_layer(MLKEM, PLAN)
    keyed = score_layer({**MLKEM, "f6_kind": "keyed_not_bypassable"}, PLAN)
    assert keyless["overall"] < 25 and keyed["overall"] <= keyless["overall"]


def test_pqc_layer_with_a_weak_construction_would_not_stay_low():
    weak = score_layer({**MLKEM, "f4_level": "no_padding_deterministic"}, PLAN)
    assert weak["classical"] > 50


# ----------------------------------------------------------------------------- grover (symmetric) layers
def test_aes256_gcm_layer_is_low():
    layer = {"f1_kind": "grover", "effective_bits": grover_effective_bits(256), "f4_level": "aead_or_oaep",
             "f6_kind": "keyless"}
    s = score_layer(layer, PLAN)
    assert s["factors"]["F1"] == 10 and s["factors"]["F2"] is None and s["band"] == "Low"


def test_a_weak_symmetric_key_scores_higher_than_a_strong_one():
    def layer(bits):
        return {"f1_kind": "grover", "effective_bits": grover_effective_bits(bits), "f4_level": "aead_or_oaep",
                "f6_kind": "keyless"}
    assert score_layer(layer(128), PLAN)["quantum"] > score_layer(layer(256), PLAN)["quantum"]


def test_shor_layer_without_modulus_is_rejected():
    with pytest.raises(ValueError):
        score_layer({**RSA, "f4_level": "aead_or_oaep"}, PLAN)


# ----------------------------------------------------------------------------- Z scenarios
def test_smaller_z_never_lowers_the_score():
    layer = rsa(2048, "aead_or_oaep")
    rows = score_over_z(layer, [5, 10, 20], PLAN)
    assert [r["Z"] for r in rows] == [5, 10, 20]
    overall = [r["overall"] for r in rows]
    assert overall == sorted(overall, reverse=True) and overall[0] > overall[2]


def test_z_scenarios_default_to_5_10_20():
    assert [r["Z"] for r in score_over_z(rsa(512, "no_padding_deterministic"))] == [5, 10, 20]


# ----------------------------------------------------------------------------- bands and project score
@pytest.mark.parametrize("score,expected", [(0, "Low"), (24.9, "Low"), (24.96, "Moderate"), (25, "Moderate"),
                                             (49.9, "Moderate"), (50, "High"), (74.9, "High"), (75, "Critical"),
                                             (100, "Critical")])
def test_band_edges(score, expected):
    assert band(score) == expected


def test_project_score_is_a_weakest_link_rule():
    layers = [score_layer(rsa(512, "no_padding_deterministic"), PLAN), score_layer(MLKEM, PLAN)]
    worst, average = layers[0]["overall"], (layers[0]["overall"] + layers[1]["overall"]) / 2
    project = score_project(layers)
    assert project["overall"] == pytest.approx(0.7 * worst + 0.3 * average)
    assert project["overall"] > average and project["overall"] < worst


def test_project_with_one_layer_equals_that_layer():
    layer = score_layer(rsa(1024, "no_padding_deterministic"), PLAN)
    assert score_project([layer])["overall"] == pytest.approx(layer["overall"])


def test_project_needs_a_layer():
    with pytest.raises(ValueError):
        score_project([])


def test_replacing_the_weak_layer_lowers_the_project_score():
    before = score_project([score_layer(rsa(256, "no_padding_deterministic"), PLAN)])
    after = score_project([score_layer(MLKEM, PLAN)])
    assert after["overall"] < before["overall"] and after["band"] == "Low"


# ----------------------------------------------------------------------------- non-crypto layers (weights v1.0): CRC32
CHECKSUM = {"f1_kind": "non_crypto", "f4_level": "deterministic_framing_or_key_check_oracle", "f6_kind": "keyed_bypassable"}


def test_f1_of_a_checksum_is_zero():
    assert f1("non_crypto") == 0


def test_a_checksum_layer_has_no_quantum_score_only_a_classical_one():
    s = score_layer(CHECKSUM, PLAN)
    assert s["quantum"] == 0 and s["factors"]["F2"] is None and s["factors"]["F3"] is None and s["factors"]["F5_eff"] == 0
    assert s["classical"] == pytest.approx(76.0)                     # (0.3 x 80 + 0.3 x 72) / 0.6, F6_eff = 90 x 80 / 100
    assert s["overall"] == pytest.approx(30.4) and s["band"] == "Moderate"


def test_a_checksum_cannot_score_above_its_classical_weakness():
    assert score_layer(CHECKSUM, PLAN)["overall"] <= 0.4 * 100


def test_the_non_crypto_weight_must_be_in_range():
    w = copy.deepcopy(load_weights())
    w["f1"]["non_crypto"] = 150
    with pytest.raises(ValueError):
        validate_weights(w)


def test_a_symmetric_layer_with_a_random_256_bit_key_and_a_sound_construction_scores_low():
    layer = {"f1_kind": "grover", "effective_bits": grover_effective_bits(256), "f4_level": "aead_or_oaep", "f6_kind": "keyed_bypassable"}
    s = score_layer(layer, PLAN)
    assert s["band"] == "Low" and s["overall"] == pytest.approx(7.3, abs=0.05)
