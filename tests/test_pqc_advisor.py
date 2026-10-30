"""Tests for src/pqc_advisor.py and data/pqc_recommendations.json (Phase 2, Week 1, Days 3-4).

The size table is compared with the sizes the libraries really produce, so a typo in the JSON
file (or a library change) fails here.
"""
import copy
import json

import pytest

from src import pqc_advisor as adv
from src.layers import LAYERS

kyber = pytest.importorskip("kyber_py.ml_kem")
dilithium = pytest.importorskip("dilithium_py.ml_dsa")

# FIPS 203 table 3 and FIPS 204 table 2 (bytes), written out independently of the JSON file.
FIPS_203 = {"ML-KEM-512": (800, 1632, 768), "ML-KEM-768": (1184, 2400, 1088), "ML-KEM-1024": (1568, 3168, 1568)}
FIPS_204 = {"ML-DSA-44": (1312, 2560, 2420), "ML-DSA-65": (1952, 4032, 3309), "ML-DSA-87": (2592, 4896, 4627)}


def _data():
    return copy.deepcopy(adv.load_recommendations())


def test_file_loads_and_is_checked():
    data = adv.load_recommendations()
    assert data["version"]
    assert set(data["projects"]) == set(adv.PROJECTS)


@pytest.mark.parametrize("project", adv.PROJECTS)
@pytest.mark.parametrize("layer", LAYERS)
def test_every_layer_has_technique_set_sizes_reason(project, layer):
    rec = adv.advise(project, layer)
    for field in adv.REQUIRED_KEYS:
        assert field in rec
    assert rec["technique"].strip() and rec["reason"].strip()
    if rec["status"] == "present":
        assert rec["standard"]
        assert rec["sizes"], "a present layer must show sizes"


@pytest.mark.parametrize("project", adv.PROJECTS)
def test_encryption_is_hybrid_ml_kem_768_with_aes_gcm(project):
    rec = adv.advise(project, "encryption")
    assert rec["parameter_set"] == "ML-KEM-768"
    assert rec["symmetric"] == "AES-256-GCM"
    assert rec["sizes"]["ML-KEM-768"]["ciphertext"] == 1088


def test_not_present_layers_match_layer_facts():
    facts = json.loads((adv.ROOT / "data" / "risk_layer_facts.json").read_text(encoding="utf-8"))["projects"]
    names = {"image": "Final-Year-project-part1", "video": "Secure-Video-Steganography"}
    for project, name in names.items():
        for layer in ("frame_key", "integrity"):
            fact = facts[name][layer].get("status")
            if fact == "not_present":
                assert adv.advise(project, layer)["status"] == "not_present"
            else:
                assert adv.advise(project, layer)["status"] == "present"


def test_pinned_commits_match_the_scanner_output():
    findings = json.loads((adv.ROOT / "outputs" / "findings.json").read_text(encoding="utf-8"))["projects"]
    data = adv.load_recommendations()["projects"]
    for project in adv.PROJECTS:
        name = data[project]["project_name"]
        assert findings[name]["commit"] == data[project]["pinned_commit"]


@pytest.mark.parametrize("name", sorted(FIPS_203))
def test_ml_kem_sizes_match_fips_203_and_the_library(name):
    ek_size, dk_size, ct_size = FIPS_203[name]
    stored = adv.sizes_for(name)
    assert (stored["public_key"], stored["secret_key"], stored["ciphertext"]) == (ek_size, dk_size, ct_size)
    scheme = getattr(kyber, name.replace("-", "_"))
    ek, dk = scheme.keygen()
    key, ct = scheme.encaps(ek)
    assert (len(ek), len(dk), len(ct), len(key)) == (ek_size, dk_size, ct_size, 32)
    assert stored["shared_secret"] == 32


@pytest.mark.parametrize("name", sorted(FIPS_204))
def test_ml_dsa_sizes_match_fips_204_and_the_library(name):
    pk_size, sk_size, sig_size = FIPS_204[name]
    stored = adv.sizes_for(name)
    assert (stored["public_key"], stored["secret_key"], stored["signature"]) == (pk_size, sk_size, sig_size)
    scheme = getattr(dilithium, name.replace("-", "_"))
    pk, sk = scheme.keygen()
    sig = scheme.sign(sk, b"week 1")
    assert (len(pk), len(sk), len(sig)) == (pk_size, sk_size, sig_size)


def test_hybrid_overhead_is_ciphertext_nonce_tag():
    assert adv.hybrid_overhead_bytes() == 1088 + 12 + 16


def test_unknown_names_are_rejected():
    with pytest.raises(ValueError):
        adv.advise("audio", "encryption")
    with pytest.raises(ValueError):
        adv.advise("image", "signature")
    with pytest.raises(KeyError):
        adv.sizes_for("ML-KEM-999")


def test_advise_returns_a_copy():
    first = adv.advise("image", "encryption")
    first["technique"] = "changed"
    first["sizes"]["ML-KEM-768"]["ciphertext"] = 0
    again = adv.advise("image", "encryption")
    assert again["technique"] != "changed"
    assert again["sizes"]["ML-KEM-768"]["ciphertext"] == 1088


def _write(tmp_path, data):
    path = tmp_path / "rec.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_loader_rejects_a_missing_layer(tmp_path):
    data = _data()
    del data["projects"]["video"]["layers"]["integrity"]
    with pytest.raises(ValueError, match="missing layer integrity"):
        adv.load_recommendations(_write(tmp_path, data))


def test_loader_rejects_a_missing_field(tmp_path):
    data = _data()
    del data["projects"]["image"]["layers"]["encryption"]["reason"]
    with pytest.raises(ValueError, match="missing field reason"):
        adv.load_recommendations(_write(tmp_path, data))


def test_loader_rejects_an_unknown_parameter_set(tmp_path):
    data = _data()
    data["projects"]["image"]["layers"]["encryption"]["parameter_set"] = "ML-KEM-999"
    with pytest.raises(ValueError, match="unknown size entry"):
        adv.load_recommendations(_write(tmp_path, data))


def test_loader_rejects_bad_json_and_missing_file(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        adv.load_recommendations(bad)
    with pytest.raises(ValueError, match="not found"):
        adv.load_recommendations(tmp_path / "nothing.json")


def test_command_line_runs(capsys):
    assert adv.main(["--project", "both"]) == 0
    out = capsys.readouterr().out
    assert "ML-KEM-768" in out and "Hybrid blob overhead: 1116 bytes" in out
