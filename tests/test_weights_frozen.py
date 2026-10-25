"""Weights v0.1 are frozen (plan v3, Week 1 Day 5). Changing any of them must change this test on purpose,
together with a version bump and a note in docs/risk_model.md."""
import json

from src.risk_score import WEIGHTS_PATH

FROZEN_V0_1 = {
    "version": "v0.1",
    "quantum": {"F1": 0.5, "F2": 0.25, "F5": 0.25},
    "classical": {"F3": 0.4, "F4": 0.3, "F6": 0.3},
    "overall": {"quantum": 0.6, "classical": 0.4},
    "project": {"worst_layer": 0.7, "average_layers": 0.3},
    "bands": [[75, "Critical"], [50, "High"], [25, "Moderate"], [0, "Low"]],
    "f1": {"shor_broken": 100, "grover_effective_bits": [[128, 10], [112, 30]], "grover_below": 60, "nist_pqc": 5},
    "f2": {"offset": 2, "span": 3, "min": 20, "max": 100},
    "f3": {"upper_exclusive": [[513, 100], [1024, 80], [2048, 50]], "otherwise": 10},
    "f4": {"no_padding_deterministic": 100, "deterministic_framing_or_key_check_oracle": 80,
           "padding_without_aead": 40, "aead_or_oaep": 5},
    "f6": {"keyless": 100, "keyed_bypassable": 90, "keyed_not_bypassable": 30},
}


def test_weights_file_matches_the_frozen_v0_1_values():
    actual = json.loads(WEIGHTS_PATH.read_text(encoding="utf-8"))
    assert {key: actual[key] for key in FROZEN_V0_1} == FROZEN_V0_1
