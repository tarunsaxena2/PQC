"""Tests for src/layers.py (finding -> layer), using the real findings of both pinned projects."""
import copy
import json
from pathlib import Path

from src.layers import LAYERS, UNASSIGNED, by_layer, layer_counts, layer_of

DATA = Path(__file__).parent / "data" / "layers_sample_findings.json"
IMAGE = "Final-Year-project-part1"
VIDEO = "Secure-Video-Steganography"


def _findings():
    return json.loads(DATA.read_text(encoding="utf-8"))["findings"]


def _f(file="x.py", primitive="RSA", purpose="keygen", project="P"):
    return {"file": file, "primitive": primitive, "usage_purpose": purpose, "project": project}


def test_fixture_has_both_projects():
    projects = {f["project"] for f in _findings()}
    assert projects == {IMAGE, VIDEO}
    assert len(_findings()) == 31


def test_no_real_finding_is_unassigned():
    assert by_layer(_findings())[UNASSIGNED] == []


def test_image_project_layers():
    assert layer_counts(_findings(), IMAGE) == {"encryption": 21, "frame_key": 0, "integrity": 0, UNASSIGNED: 0}


def test_video_project_layers():
    assert layer_counts(_findings(), VIDEO) == {"encryption": 9, "frame_key": 1, "integrity": 0, UNASSIGNED: 0}


def test_video_frame_key_is_the_sha256_in_frame_selector():
    (item,) = by_layer(_findings(), VIDEO)["frame_key"]
    assert item["file"] == "frame_selector.py" and item["primitive"] == "SHA"


def test_counts_add_up_to_the_input():
    findings = _findings()
    assert sum(layer_counts(findings).values()) == len(findings)
    assert sum(layer_counts(findings, VIDEO).values()) == 10


def test_every_layer_is_always_a_key():
    assert set(layer_counts([])) == {*LAYERS, UNASSIGNED}


def test_frame_file_wins_over_other_rules():
    assert layer_of(_f(file="frame_select_v2.py", primitive="RSA", purpose="sign")) == "frame_key"


def test_signature_is_integrity():
    assert layer_of(_f(primitive="DSA", purpose="sign")) == "integrity"
    assert layer_of(_f(primitive="ECC", purpose="verify")) == "integrity"


def test_hash_outside_frame_file_is_integrity():
    assert layer_of(_f(file="payload.py", primitive="SHA", purpose="hash")) == "integrity"


def test_cipher_is_encryption():
    assert layer_of(_f(primitive="AES", purpose="encrypt")) == "encryption"
    assert layer_of(_f(primitive="RSA", purpose="unknown")) == "encryption"


def test_unknown_primitive_is_unassigned_not_dropped():
    groups = by_layer([_f(primitive="WEIRD")])
    assert len(groups[UNASSIGNED]) == 1


def test_windows_path_separators_are_handled():
    assert layer_of(_f(file="video\\frame_selector.py", primitive="SHA", purpose="hash")) == "frame_key"


def test_findings_are_not_modified():
    findings = _findings()
    before = copy.deepcopy(findings)
    by_layer(findings)
    assert findings == before


def test_project_filter_ignores_other_projects():
    assert sum(layer_counts(_findings(), "Nope").values()) == 0
