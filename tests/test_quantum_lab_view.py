"""Tests for src/quantum_lab_view.py: the rows the Quantum Lab page shows, built from synthetic but valid evidence."""
from pathlib import Path

import pytest

from src import evidence_gate
from src import quantum_lab_view as view
from tests.test_evidence_gate import _find, _world, _write

ROOT = Path(__file__).resolve().parents[1]


def _builders():
    return [str((ROOT / b).resolve()) for b in evidence_gate.BUILDERS]


# ----------------------------------------------------------------------------- loading
def test_missing_files_give_empty_lists(tmp_path):
    assert view.load_all(tmp_path / "a.json", tmp_path / "b.json") == ([], [])


def test_files_are_loaded(tmp_path):
    runs, metrics = _world(tmp_path)
    runs_path, metrics_path = _write(tmp_path, runs, metrics)
    loaded_runs, loaded_metrics = view.load_all(runs_path, metrics_path)
    assert len(loaded_runs) == len(runs) and len(loaded_metrics) == 3


# ----------------------------------------------------------------------------- evidence table
def test_one_evidence_row_per_run_with_the_facts_a_report_needs(tmp_path):
    runs, _ = _world(tmp_path)
    rows = view.evidence_rows(runs)
    assert len(rows) == len(runs)
    first = rows[0]
    for key in ("experiment", "question", "shots", "success %", "theory %", "fit p", "seed", "run time s", "qiskit", "aer", "code",
                "uncommitted code", "id"):
        assert key in first
    assert all(r["uncommitted code"] == "no" and r["qiskit"] == "2.6.1" and r["aer"] == "0.18.0" for r in rows)
    assert all(0 <= r["success %"] <= 100 for r in rows)


def test_the_question_says_what_was_asked(tmp_path):
    runs, _ = _world(tmp_path)
    assert view.question(_find(runs, "q2_shor", N=15, a=7)) == "factor N = 15 with a = 7, 4 phase bits"
    grover = view.question(_find(runs, "q3_grover", instance_secret=0xA7, iterations=3))
    assert "0xA7" in grover and "3 iteration" in grover


def test_the_analyzer_context_is_shown(tmp_path):
    runs, _ = _world(tmp_path)
    record = _find(runs, "q2_shor", N=15, a=7)
    record["problem"]["context"] = "stego_analyzer"
    assert view.question(record).endswith(", stego_analyzer")


# ----------------------------------------------------------------------------- histograms
def test_the_shor_histogram_shows_the_four_peaks_with_their_expected_counts(tmp_path):
    runs, _ = _world(tmp_path)
    rows = view.histogram_rows(_find(runs, "q1_shor", N=15))
    assert {r["outcome"] for r in rows[:4]} == {"0000", "0100", "1000", "1100"}
    assert all(abs(r["expected"] - 256) < 1 for r in rows[:4]) and all(len(r["outcome"]) == 4 for r in rows)
    assert sum(r["measured"] for r in rows) <= 1024


def test_the_histogram_is_limited_to_the_top_outcomes(tmp_path):
    runs, _ = _world(tmp_path)
    assert len(view.histogram_rows(_find(runs, "q1_shor", N=21), top=5)) == 5


def test_the_grover_histogram_puts_the_secret_first(tmp_path):
    runs, _ = _world(tmp_path)
    rows = view.histogram_rows(_find(runs, "q3_grover", instance_secret=0xA7, iterations=12))
    assert rows[0]["outcome"] == "10100111" and rows[0]["measured"] >= 1020 and rows[0]["expected"] > 1000


def test_an_unknown_experiment_has_no_histogram():
    assert view.histogram_rows({"experiment": "q9", "problem": {}, "shots": 1, "counts": {}, "result": {}}) == []


# ----------------------------------------------------------------------------- grover curve, metrics, descriptions
def test_the_grover_curve_is_for_the_secret_with_the_most_records_sorted_by_iterations(tmp_path):
    runs, _ = _world(tmp_path)
    rows = view.grover_curve_rows(runs)
    assert [r["iterations"] for r in rows] == [3, 12] and {r["secret"] for r in rows} == {"0xA7"}
    assert rows[1]["measured %"] > 95 and rows[1]["theory %"] > 99 and rows[0]["measured %"] < 40


def test_the_grover_curve_can_be_asked_for_another_secret_and_is_empty_without_grover_runs(tmp_path):
    runs, _ = _world(tmp_path)
    assert [r["secret"] for r in view.grover_curve_rows(runs, 0x3C)] == ["0x3C"]
    assert view.grover_curve_rows([r for r in runs if r["experiment"] != "q3_grover"]) == []


def test_metrics_rows_are_sorted_by_n_and_label_the_estimate(tmp_path):
    _, metrics = _world(tmp_path)
    rows = view.metrics_rows(list(reversed(metrics)))
    assert [r["n"] for r in rows] == [4, 5, 6] and all(r["qubits"] == r["2n+3"] for r in rows)
    assert all("ESTIMATE cx x 2n" in r for r in rows)


def test_the_description_is_read_or_reported_missing(tmp_path):
    runs, _ = _world(tmp_path)
    assert view.description_text(runs[0], tmp_path) == "diagram"
    (tmp_path / runs[0]["circuit_diagram"]).unlink()
    assert "is missing" in view.description_text(runs[0], tmp_path)


# ----------------------------------------------------------------------------- verification table
def test_a_complete_honest_set_passes_the_verification_table(tmp_path):
    runs, metrics = _world(tmp_path, with_q2_n21=True)
    runs_path, metrics_path = _write(tmp_path, runs, metrics)
    rows = view.verification_rows(runs_path, metrics_path, tmp_path, _builders())
    assert rows[0]["status"] == "PASS" and "agree with their counts" in rows[0]["detail"]
    guard = [r for r in rows if r["check"].startswith("Static guard")]
    assert len(guard) == len(evidence_gate.BUILDERS) and all(r["status"] == "PASS" for r in guard)


def test_a_tampered_record_makes_the_verification_table_fail_and_names_the_problem(tmp_path):
    runs, metrics = _world(tmp_path)
    _find(runs, "q1_shor", N=15)["result"]["success_shots"] += 10
    runs_path, metrics_path = _write(tmp_path, runs, metrics)
    rows = view.verification_rows(runs_path, metrics_path, tmp_path, _builders())
    assert rows[0]["status"] == "FAIL"
    assert any(r["check"] == "gate problem" and "counts give" in r["detail"] for r in rows)


def test_a_shortcut_in_a_builder_shows_up_in_the_guard_rows(tmp_path):
    runs, metrics = _world(tmp_path)
    runs_path, metrics_path = _write(tmp_path, runs, metrics)
    bad = tmp_path / "bad.py"
    bad.write_text("r = classical_order(7, 15)\n", encoding="utf-8")
    rows = view.verification_rows(runs_path, metrics_path, tmp_path, [str(bad)])
    guard = next(r for r in rows if r["check"].startswith("Static guard"))
    assert guard["status"] == "FAIL" and "classical_order" in guard["detail"]


def test_optional_runs_that_were_not_done_appear_as_notes(tmp_path):
    runs, metrics = _world(tmp_path)
    runs_path, metrics_path = _write(tmp_path, runs, metrics)
    rows = view.verification_rows(runs_path, metrics_path, tmp_path, [])
    assert any(r["status"] == "note" and "q2_shor" in r["detail"] for r in rows)
