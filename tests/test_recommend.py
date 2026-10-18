"""Day 14: the recommendation engine, its primitive x purpose table, and its use in the CBOM."""
import itertools
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import cbom  # noqa: E402
import quantum_mapper as qm  # noqa: E402
import recommend as R  # noqa: E402
import scanner  # noqa: E402

PURPOSES = ("keygen", "encrypt", "decrypt", "sign", "verify", "key-agreement",
            "hash", "random", "key-material", "unknown", None)
KEM, DSA_ = "ML-KEM-768", "ML-DSA-65"

# ---- the table: public-key primitives x purpose -> what they become -------------------------
TABLE = {
    # (primitive, purpose): (algorithm, replaces_purpose)
    ("RSA", "encrypt"): ("ML-KEM-768 + AES-256-GCM", "encryption"),
    ("RSA", "decrypt"): ("ML-KEM-768 + AES-256-GCM", "encryption"),
    ("RSA", "key-agreement"): (KEM, "key-exchange"),
    ("RSA", "sign"): (DSA_, "signature"),
    ("RSA", "verify"): (DSA_, "signature"),
    ("ECC", "encrypt"): ("ML-KEM-768 + AES-256-GCM", "encryption"),
    ("ECC", "key-agreement"): (KEM, "key-exchange"),
    ("ECC", "sign"): (DSA_, "signature"),
    ("ECC", "verify"): (DSA_, "signature"),
}
AMBIGUOUS = ("keygen", "key-material", "unknown", "hash", "random", None)
BOTH = "ML-KEM-768 (encryption / key exchange) or ML-DSA-65 (signatures)"


@pytest.mark.parametrize("key,expected", sorted(TABLE.items(), key=str))
def test_primitive_by_purpose_table(key, expected):
    prim, purpose = key
    rec = R.recommend(prim, purpose)
    assert (rec["algorithm"], rec["replaces_purpose"]) == expected


@pytest.mark.parametrize("prim", ["RSA", "ECC"])
@pytest.mark.parametrize("purpose", AMBIGUOUS)
def test_unknown_purpose_says_so_for_rsa_and_ecc(prim, purpose):
    rec = R.recommend(prim, purpose)
    assert rec["algorithm"] == BOTH and rec["replaces_purpose"] == "unknown"


@pytest.mark.parametrize("purpose", PURPOSES)
def test_dsa_only_signs_and_dh_only_agrees_on_keys(purpose):
    assert R.recommend("DSA", purpose)["algorithm"] == DSA_
    assert R.recommend("DH", purpose)["algorithm"] == KEM
    assert R.recommend("DSA", purpose)["replaces_purpose"] == "signature"
    assert R.recommend("DH", purpose)["replaces_purpose"] == "key-exchange"


@pytest.mark.parametrize("prim,purpose", list(itertools.product(("RSA", "ECC", "DSA", "DH"), PURPOSES)))
def test_a_signature_never_gets_ml_kem_and_a_key_exchange_never_gets_ml_dsa(prim, purpose):
    rec = R.recommend(prim, purpose)
    if rec["replaces_purpose"] == "signature":
        assert "ML-KEM" not in rec["algorithm"] and "ML-DSA" in rec["algorithm"]
    if rec["replaces_purpose"] in ("encryption", "key-exchange"):
        assert "ML-DSA" not in rec["algorithm"] and "ML-KEM" in rec["algorithm"]


def test_slh_dsa_is_offered_for_long_lived_signatures_only():
    sig = R.recommend("RSA", "sign")
    assert any("SLH-DSA" in a for a in sig["alternatives"]) and "FIPS 205" in sig["summary"]
    assert not any("SLH-DSA" in a for a in R.recommend("RSA", "encrypt")["alternatives"])
    assert any("X25519MLKEM768" in a for a in R.recommend("ECC", "key-agreement")["alternatives"])


# ---- symmetric, hash, legacy, random ----------------------------------------------------------

@pytest.mark.parametrize("bits,flags,action,algorithm", [
    (128, [], "migrate", "AES-256-GCM"),
    (192, [], "migrate", "AES-256-GCM"),
    (256, [], "keep", "AES-256-GCM"),
    (None, [], "review", "AES-256-GCM"),
    (256, ["ECB"], "fix-now", "AES-256-GCM"),
    (128, ["ECB"], "fix-now", "AES-256-GCM"),
    (256, ["HARDCODED_KEY"], "fix-now", "AES-256-GCM"),
    (256, ["HARDCODED_IV"], "fix-now", "AES-256-GCM"),
])
def test_aes_rows(bits, flags, action, algorithm):
    rec = R.recommend("AES", "encrypt", flags, bits)
    assert rec["algorithm"] == algorithm and rec["action"] == action
    assert rec["replaces_purpose"] == "symmetric-encryption"


def test_a_hardcoded_secret_is_never_called_fine():
    for bits in (128, 256):
        for flag in ("HARDCODED_KEY", "HARDCODED_IV"):
            rec = R.recommend("AES", "encrypt", [flag], bits)
            assert rec["action"] == "fix-now", (bits, flag)
    assert "hard-coded" in R.recommend("AES", "encrypt", ["HARDCODED_KEY"], 256)["summary"]


@pytest.mark.parametrize("bits,flags,action", [
    (256, [], "keep"), (384, [], "keep"), (512, [], "keep"), (None, [], "keep"),
    (224, [], "migrate"), (160, [], "migrate"),
    (None, ["WEAK_HASH"], "fix-now"), (128, ["WEAK_HASH"], "fix-now"),
])
def test_hash_rows(bits, flags, action):
    rec = R.recommend("SHA", "hash", flags, bits)
    assert rec["action"] == action and rec["replaces_purpose"] == "hash"
    if action != "keep":
        assert rec["algorithm"] == "SHA-256 or SHA3-256"


@pytest.mark.parametrize("name", qm.LEGACY_CIPHERS)
def test_legacy_ciphers_become_aes_256_gcm_now(name):
    rec = R.recommend(name)
    assert rec["algorithm"] == "AES-256-GCM" and rec["action"] == "fix-now"


def test_random_and_unrecognised():
    rng = R.recommend(None, "random", ["INSECURE_RNG"], None, "RNG")
    assert "secure random" in rng["algorithm"] and rng["action"] == "fix-now" and rng["replaces_purpose"] == "randomness"
    rec = R.recommend(None)
    assert rec["algorithm"] == "Manual review" and rec["action"] == "review"


def test_every_primitive_the_mapper_knows_has_a_real_recommendation():
    for name in qm.PRIMITIVE_TABLE:
        rec = R.recommend(name)
        assert rec["algorithm"] != "Manual review", name


# ---- invariants over the whole grid -------------------------------------------------------------

ALL_PRIMS = list(qm.PRIMITIVE_TABLE) + [None]


@pytest.mark.parametrize("prim,purpose", list(itertools.product(ALL_PRIMS, PURPOSES)))
def test_every_cell_is_complete_and_valid(prim, purpose):
    rec = R.recommend(prim, purpose)
    for field in ("algorithm", "standard", "rationale", "replaces_purpose", "action", "alternatives", "summary"):
        assert field in rec, field
    assert rec["algorithm"] and rec["standard"] and rec["rationale"] and rec["summary"]
    assert rec["replaces_purpose"] in R.REPLACES and rec["action"] in R.ACTIONS
    assert isinstance(rec["alternatives"], list)


@pytest.mark.parametrize("flag", sorted(R.CLASSICAL_FLAGS))
def test_a_classical_weakness_makes_a_public_key_finding_fix_now(flag):
    rec = R.recommend("RSA", "encrypt", [flag], 1024)
    assert rec["action"] == "fix-now" and "Fix first" in rec["rationale"]
    assert R.recommend("RSA", "encrypt", [], 3072)["action"] == "migrate"


def test_recommend_for_reads_a_finding():
    f = {"canonical_primitive": "RSA", "usage_purpose": "sign", "flags": ["SMALL_KEY"], "size_used_bits": 1024,
         "primitive": "RSA"}
    rec = R.recommend_for(f)
    assert rec["replaces_purpose"] == "signature" and rec["action"] == "fix-now"
    assert R.recommend_for({"canonical_primitive": "AES", "key_size": 128})["action"] == "migrate"


# ---- combine() --------------------------------------------------------------------------------------

def test_combine_one_use_keeps_the_recommendation():
    recs = [R.recommend("RSA", "sign"), R.recommend("RSA", "verify")]
    out = R.combine(recs)
    assert out["algorithm"] == DSA_ and out["replaces_purpose"] == "signature"
    assert out["by_purpose"] == [{"replaces_purpose": "signature", "algorithm": DSA_, "action": "migrate", "findings": 2}]


def test_combine_mixed_uses_lists_each():
    out = R.combine([R.recommend("RSA", "sign")] * 2 + [R.recommend("RSA", "encrypt")])
    assert out["replaces_purpose"] == "mixed"
    assert [(b["replaces_purpose"], b["findings"]) for b in out["by_purpose"]] == [("signature", 2), ("encryption", 1)]
    assert "ML-DSA-65 [signature]" in out["algorithm"] and "ML-KEM-768 + AES-256-GCM [encryption]" in out["algorithm"]
    assert "FIPS 203" in out["standard"] and "FIPS 204" in out["standard"]


def test_combine_most_urgent_action_wins():
    out = R.combine([R.recommend("RSA", "sign"), R.recommend("RSA", "sign", ["SMALL_KEY"])])
    assert out["action"] == "fix-now" and out["replaces_purpose"] == "signature"
    out = R.combine([R.recommend("SHA", "hash", [], 256), R.recommend("SHA", "hash", ["WEAK_HASH"])])
    assert out["replaces_purpose"] == "hash" and out["action"] == "fix-now" and out["algorithm"] == "SHA-256 or SHA3-256"
    assert sum(b["findings"] for b in out["by_purpose"]) == 2


def test_combine_is_deterministic_and_rejects_nothing():
    recs = [R.recommend("RSA", "sign"), R.recommend("RSA", "encrypt"), R.recommend("RSA", "unknown")]
    assert json.dumps(R.combine(recs), sort_keys=True) == json.dumps(R.combine(list(reversed(recs))), sort_keys=True)
    with pytest.raises(ValueError):
        R.combine([])


# ---- the CBOM uses the engine (the L5 loophole) ---------------------------------------------------------

def build(findings):
    base = {"project": "P", "file": "a.java", "line": 1, "confidence": "high"}
    return cbom.build_cbom(qm.map_findings([dict(base, line=i + 1, **f) for i, f in enumerate(findings)]), None)


def test_cbom_signature_only_rsa_is_ml_dsa_not_ml_kem():
    doc = build([{"primitive": "RSA", "usage_purpose": "sign", "modulus_bits": 3072, "key_size": 3072}])
    pqc = doc["entries"][0]["recommended_pqc"]
    assert pqc["algorithm"] == DSA_ and "ML-KEM" not in pqc["algorithm"]
    assert pqc["replaces_purpose"] == "signature" and cbom.validate_cbom(doc) == []


def test_cbom_mixed_entry_has_by_purpose():
    doc = build([{"primitive": "RSA", "usage_purpose": "sign"}, {"primitive": "RSA", "usage_purpose": "encrypt"}])
    pqc = doc["entries"][0]["recommended_pqc"]
    assert pqc["replaces_purpose"] == "mixed" and len(pqc["by_purpose"]) == 2
    assert {b["replaces_purpose"] for b in pqc["by_purpose"]} == {"signature", "encryption"}


def test_cbom_java_signature_fixture_end_to_end():
    findings = [f for f in scanner.scan_path(str(ROOT / "tests" / "lang_fixtures" / "java"))
                if f["file"] == "SignatureAlgos.java"]
    doc = cbom.build_cbom(qm.map_findings(findings), None)
    assert doc["entries"] and all(e["recommended_pqc"]["replaces_purpose"] == "signature" for e in doc["entries"])
    assert all("ML-KEM" not in e["recommended_pqc"]["algorithm"] for e in doc["entries"])


def test_cbom_flags_urgent_rows_and_keeps_good_ones():
    doc = build([{"primitive": "AES", "usage_purpose": "encrypt", "key_size": 256, "flags": []},
                 {"primitive": "AES", "usage_purpose": "encrypt", "key_size": 128, "flags": ["ECB"]}])
    by_size = {e["key_size_bits"]: e["recommended_pqc"]["action"] for e in doc["entries"]}
    assert by_size == {256: "keep", 128: "fix-now"}


def test_cbom_validator_rejects_a_bad_replaces_purpose():
    doc = build([{"primitive": "RSA", "usage_purpose": "sign"}])
    doc["entries"][0]["recommended_pqc"]["replaces_purpose"] = "banana"
    assert any("replaces_purpose" in p for p in cbom.validate_entry(doc["entries"][0]))
    doc["entries"][0]["recommended_pqc"]["replaces_purpose"] = "signature"
    doc["entries"][0]["recommended_pqc"]["action"] = "someday"
    assert any("action" in p for p in cbom.validate_entry(doc["entries"][0]))


def test_cbom_schema_file_requires_replaces_purpose():
    schema = json.loads((ROOT / "schemas" / "cbom.schema.json").read_text(encoding="utf-8"))
    node = schema["properties"]["entries"]["items"]["properties"]["recommended_pqc"]
    assert "replaces_purpose" in node["required"]
    assert set(node["properties"]["replaces_purpose"]["enum"]) == set(R.REPLACES)
    assert set(node["properties"]["action"]["enum"]) == set(R.ACTIONS)


def test_committed_cbom_is_current():
    doc = json.loads((ROOT / "docs" / "cbom.json").read_text(encoding="utf-8"))
    assert doc["cbom_version"] == cbom.CBOM_VERSION == "1.1"
    assert cbom.validate_cbom(doc) == []
    assert all(e["recommended_pqc"]["replaces_purpose"] in R.REPLACES for e in doc["entries"])


def test_mapper_still_lists_both_for_purpose_agnostic_text():
    """The mapper's text is per primitive, so it names both; the purpose-aware answer is recommend.py's."""
    text = qm.map_finding({"primitive": "RSA", "file": "a", "line": 1})["pqc_replacement"]
    assert "ML-KEM" in text and "ML-DSA" in text
