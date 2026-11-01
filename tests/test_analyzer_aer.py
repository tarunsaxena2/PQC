"""The analyzer's Shor stage on real Aer runs (needs Qiskit; slow: run with python -m pytest -m slow -q)."""
import pytest

pytest.importorskip("qiskit_aer")

from src.evidence import load_runs, validate_record  # noqa: E402
from stego_analyzer import quantum_stage as qs  # noqa: E402


@pytest.mark.slow
def test_a_toy_rsa_message_is_recovered_from_a_real_shor_run_n15(tmp_path):
    out = qs.attack_toy_rsa(15, 3, pow(2, 3, 15), save_to=tmp_path / "runs.json", root=tmp_path)
    assert out["state"] == qs.BROKEN and out["factors"] == [3, 5] and out["plaintext"] == 2
    records = load_runs(tmp_path / "runs.json")
    assert records and all(validate_record(r) == [] and r["backend"] == "AerSimulator" for r in records)


@pytest.mark.slow
def test_a_second_instance_with_another_n_gives_another_answer_n21(tmp_path):
    out = qs.attack_toy_rsa(21, 5, pow(4, 5, 21), shots=256, save_to=tmp_path / "runs.json", root=tmp_path)
    assert out["state"] == qs.BROKEN and out["factors"] == [3, 7] and out["plaintext"] == 4
