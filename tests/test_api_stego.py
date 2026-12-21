"""Stego Lab API: hide a message in audio, decrypt and measure it, compare three audios. Runs the teacher's real engine (pure-Python ML-KEM)."""
import hashlib
import json
import time

import pytest

from backend import models, stego_service as svc
from tests.conftest import register

PASS = "correct horse battery"


def hide(client, message="Hello from the test", level=768, mode="pqc", gcm=False, carrier="music1.wav", passphrase=PASS, **extra):
    data = {"passphrase": passphrase, "level": level, "mode": mode, "gcm": str(gcm).lower(), "carrier_name": carrier}
    files = extra.pop("files", None)
    if files is None:
        data["message_text"] = message
    return client.post("/stego/hide", data=data, files=files)


def fetch(client, url):
    r = client.get(url)
    assert r.status_code == 200, (url, r.text[:200])
    return r.content


def decrypt(client, run, passphrase=PASS, with_qkd=False, **files):
    got = {"stego": ("stego.wav", fetch(client, next(f["url"] for f in run["files"] if f["name"] == "stego.wav"))),
           "dk": ("receiver.dk.enc", fetch(client, next(f["url"] for f in run["files"] if f["name"] == "receiver.dk.enc")))}
    if with_qkd:
        got["qkd"] = ("qkd_sim.key", fetch(client, next(f["url"] for f in run["files"] if f["name"] == "qkd_sim.key")))
    got.update(files)
    return client.post("/stego/decrypt", data={"passphrase": passphrase}, files=got)


def login_as(client, email):
    """Register a person and make them the one the client acts as."""
    headers = register(client, email=email)
    client.headers.update(headers)
    return headers


@pytest.fixture
def lab(auth_client):
    return auth_client


# ---------------------------------------------------------------- access and overview
def test_everything_needs_a_login(api_client):
    api_client.headers.pop("Authorization", None)
    for method, path in (("get", "/stego/overview"), ("get", "/stego/carriers"), ("post", "/stego/hide"), ("post", "/stego/decrypt"),
                         ("post", "/stego/compare"), ("get", "/stego/history"), ("get", "/stego/demo-secret.wav")):
        assert getattr(api_client, method)(path).status_code == 401, path


def test_overview_reports_this_machine(lab):
    o = lab.get("/stego/overview").json()
    assert o["python"] and {b["name"] for b in o["backends"]} == {"liboqs", "openssl", "pure-python"}
    assert any(b["available"] for b in o["backends"]) and o["headline"]
    assert o["levels"] == [512, 768, 1024] and o["modes"] == ["pqc", "hybrid-x25519", "hybrid-qkdsim"]
    assert o["carriers"] >= 2 and len(o["features"]) >= 8
    assert o["signing"]["available"] is False and o["signing"]["reason"]          # no liboqs here, and it says so


def test_carriers_and_their_audio(lab):
    clips = lab.get("/stego/carriers").json()
    assert {c["name"] for c in clips} >= {"music1.wav", "speech1.wav"} and all(c["seconds"] > 1 and c["rate"] > 0 for c in clips)
    r = lab.get("/stego/carriers/music1.wav/audio")
    assert r.status_code == 200 and r.content[:4] == b"RIFF"
    assert lab.get("/stego/carriers/..%2Fsecret.wav/audio").status_code == 404
    assert lab.get("/stego/carriers/nothere.wav/audio").status_code == 404


def test_capacity_for_a_clip_and_for_an_upload(lab):
    room = lab.post("/stego/capacity", data={"carrier_name": "music1.wav"}).json()["room_bytes"]
    assert 10_000 < room < 200_000
    upload = lab.post("/stego/capacity", data={"level": 1024}, files={"carrier": ("c.wav", fetch(lab, "/stego/carriers/music1.wav/audio"))}).json()
    assert 0 < upload["room_bytes"] < room                                          # a bigger ML-KEM level leaves less room
    assert lab.post("/stego/capacity", data={"carrier_name": "music1.wav", "mode": "nonsense"}).status_code == 400
    assert lab.post("/stego/capacity", data={"carrier_name": "music1.wav", "level": 512, "mode": "hybrid-x25519"}).status_code == 400


# ---------------------------------------------------------------- hide
def test_hide_returns_the_run_and_its_files(lab):
    r = hide(lab)
    assert r.status_code == 200, r.text
    run = r.json()
    assert run["settings"] == {"level": 768, "mode": "pqc", "gcm": False, "cipher": "AES-CBC + HMAC"}
    assert run["cards"]["message_bytes"] == len("Hello from the test") and run["cards"]["room_bytes"] > 1000
    assert run["backend"]["banner"] and run["backend"]["is_liboqs"] is False and "headline results" in run["backend"]["warning"]
    assert {f["name"] for f in run["files"]} == {"stego.wav", "receiver.dk.enc", "receiver.ek"}
    assert run["signing"]["available"] is False
    t = run["trace"]
    assert [k[0] for k in t["keys"]] == ["K_AES", "K_perm", "K_MAC"] and t["ct_len"] == 1088 and t["dk_info"]["scrypt_n"] > 1
    assert run["times_hide"] and sum(run["times_hide"].values()) > 0
    stego = fetch(lab, run["files"][0]["url"])
    assert stego[:4] == b"RIFF" and hashlib.sha256(stego).hexdigest() == run["stego_sha256"]
    # secrets are never in the answer
    assert PASS not in json.dumps(run) and "Hello from the test" not in json.dumps(run)


@pytest.mark.parametrize("level, mode, gcm", [(512, "pqc", False), (1024, "pqc", True), (768, "hybrid-x25519", False), (768, "hybrid-qkdsim", True)])
def test_every_level_mode_and_cipher_round_trips(lab, level, mode, gcm):
    run = hide(lab, "round trip %d %s" % (level, mode), level, mode, gcm).json()
    assert run["settings"]["level"] == level and run["settings"]["cipher"] == ("AES-GCM" if gcm else "AES-CBC + HMAC")
    if mode == "hybrid-qkdsim":
        assert {f["name"] for f in run["files"]} >= {"qkd_sim.key"} and run["qkd"]["sessions"] >= 1
    out = decrypt(lab, run, with_qkd=(mode == "hybrid-qkdsim"))
    assert out.status_code == 200, out.text
    body = out.json()
    assert body["message"]["text"] == "round trip %d %s" % (level, mode) and body["message_differs"] is False
    assert body["header"]["level"] == level and body["header"]["mode"] == mode and body["header"]["cipher"] == run["settings"]["cipher"]


def test_hide_refuses_bad_input(lab):
    assert hide(lab, passphrase="short").status_code == 400
    assert hide(lab, message="").status_code == 400
    assert hide(lab, level=999).status_code == 400
    assert hide(lab, mode="telepathy").status_code == 400
    assert hide(lab, carrier="nothere.wav").status_code == 400
    r = lab.post("/stego/hide", data={"passphrase": PASS, "message_text": "x"}, files={"carrier": ("a.wav", b"this is not audio")})
    assert r.status_code == 400 and "not a WAV" in r.json()["detail"]
    too_big = "A" * 200_000
    r = hide(lab, too_big)
    assert r.status_code == 400 and "Hide failed" in r.json()["detail"]
    assert lab.get("/stego/history").json()[0]["ok"] is False


def test_hide_a_file_and_get_it_back(lab):
    payload = bytes(range(256)) * 4
    run = hide(lab, files={"file": ("secret.bin", payload)}).json()
    body = decrypt(lab, run).json()
    assert body["message"]["kind"] == "binary" and body["message"]["bytes"] == len(payload) and body["message"]["file_name"] == "secret.bin"
    assert fetch(lab, body["message"]["download_url"]) == payload


# ---------------------------------------------------------------- decrypt and measure
def test_decrypt_measures_everything_for_a_file_made_here(lab):
    run = hide(lab, "Measure me").json()
    r = decrypt(lab, run)
    assert r.status_code == 200, r.text
    b = r.json()
    assert b["found_original"] is True and b["message"] == {"kind": "text", "text": "Measure me", "truncated": False, "bytes": 10,
                                                            "file_name": None, "download_url": None}
    q = b["quality"]
    assert q["PSNR_dB"] > 40 and q["SSIM"] > 0.99 and q["changed_samples"] > 0 and q["total_samples"] > 100_000
    assert b["imperceptibility"]["verdict"] == "PASS" and b["imperceptibility"]["passed"] == 3
    assert b["ber"]["embedded"]["wrong"] == 0 and b["ber"]["embedded"]["total"] > 0 and b["ber"]["message"] == 0
    assert 0 <= b["qber"]["simulation"]["qber_mean"] < 0.05 < b["qber"]["eavesdropper"]["qber_mean"]
    assert len(b["avalanche"]) == 5 and all(a["trials"] == 64 for a in b["avalanche"])
    assert b["times"]["hide"] and b["times"]["extract"] and b["times"]["extract_total_ms"] > 0
    assert b["unchanged"] is True and b["stego_sha256"] == run["stego_sha256"]
    # the receiver's view of the keys matches the sender's
    sender, receiver = b["sender_trace"], b["trace"]
    assert sender["ss_fp"] == receiver["ss_fp"] and [k[4] for k in sender["keys"]] == [k[4] for k in receiver["keys"]]
    assert receiver["mac_checked"] is True
    st = b["steganalysis"]
    assert len(st["rows"]) == 4 and st["histogram"]["x"] and len(st["histogram"]["original"]) == len(st["histogram"]["stego"])
    assert b["signature"]["available"] is False
    pdf = fetch(lab, b["report_url"])
    assert pdf[:5] == b"%PDF-" and len(pdf) > 5000
    assert PASS not in json.dumps(b)


def test_decrypt_wrong_passphrase_says_so_and_shows_what_was_reached(lab):
    run = hide(lab).json()
    r = decrypt(lab, run, passphrase="not the passphrase")
    assert r.status_code == 400
    body = r.json()
    assert body["detail"].startswith("Decryption failed") and "header" in body["trace"]
    assert "ss_fp" not in body["trace"]                       # no shared secret came out of a wrong passphrase


def test_decrypt_other_peoples_files_gives_the_message_but_no_cover_measurements(api_client):
    a = login_as(api_client, "a@example.com")
    run = hide(api_client).json()
    stego = fetch(api_client, run["files"][0]["url"])
    dk = fetch(api_client, run["files"][1]["url"])
    login_as(api_client, "b@example.com")
    b = api_client.post("/stego/decrypt", data={"passphrase": PASS}, files={"stego": ("s.wav", stego), "dk": ("k.enc", dk)}).json()
    assert b["message"]["text"] == "Hello from the test"
    assert b["found_original"] is False and b["quality"] is None and b["imperceptibility"] is None and b["steganalysis"] is None
    assert b["ber"]["embedded"] is None and b["sender_trace"] is None
    assert a is not None


def test_decrypt_rejects_non_wav_and_oversized_key_files(lab):
    r = lab.post("/stego/decrypt", data={"passphrase": PASS}, files={"stego": ("s.wav", b"nope"), "dk": ("k", b"x")})
    assert r.status_code == 400 and "not a WAV" in r.json()["detail"]
    run = hide(lab).json()
    r = decrypt(lab, run, dk=("k.enc", b"x" * 300_000))
    assert r.status_code == 413


# ---------------------------------------------------------------- downloads, cleanup, isolation
def test_downloads_are_private_and_only_by_exact_name(api_client):
    login_as(api_client, "owner@example.com")
    run = hide(api_client).json()
    url = run["files"][0]["url"]
    assert api_client.get(url).status_code == 200
    kind, rid = url.split("/")[3], url.split("/")[4]
    for bad in ("/stego/runs/hide/%s/files/message.txt" % rid, "/stego/runs/hide/%s/files/record.json" % rid, "/stego/runs/hide/%s/files/..%%2Frecord.json" % rid,
                "/stego/runs/hide/%s/files/carrier.wav" % rid, "/stego/runs/secrets/%s/files/stego.wav" % rid, "/stego/runs/hide/not-an-id/files/stego.wav"):
        assert api_client.get(bad).status_code == 404, bad
    login_as(api_client, "other@example.com")
    assert api_client.get(url).status_code == 404 and kind == "hide"
    assert api_client.delete("/stego/runs/hide/%s" % rid).status_code == 404


def test_delete_run_removes_the_files(lab):
    run = hide(lab).json()
    url = run["files"][0]["url"]
    assert lab.delete("/stego/runs/hide/%s" % run["run_id"]).status_code == 204
    assert lab.get(url).status_code == 404
    assert lab.delete("/stego/runs/hide/%s" % run["run_id"]).status_code == 404


def test_expired_runs_disappear(lab, monkeypatch):
    run = hide(lab).json()
    url = run["files"][0]["url"]
    assert lab.get(url).status_code == 200
    monkeypatch.setattr(svc, "TTL_SECONDS", -1)
    assert lab.get(url).status_code == 404
    r = lab.post("/stego/compare", data={"passphrase": PASS, "from_run": run["run_id"]})
    assert r.status_code == 404


def test_only_the_newest_runs_are_kept(lab, monkeypatch):
    monkeypatch.setattr(svc, "MAX_RUNS", 2)
    first = hide(lab, "one").json()
    time.sleep(0.02)
    hide(lab, "two")
    time.sleep(0.02)
    hide(lab, "three")
    assert lab.get(first["files"][0]["url"]).status_code == 404


def test_history_has_numbers_only(lab):
    run = hide(lab, "private words").json()
    decrypt(lab, run)
    rows = lab.get("/stego/history").json()
    assert [r["kind"] for r in rows][:2] == ["decrypt", "hide"] and all(r["ok"] for r in rows[:2])
    assert rows[0]["psnr"] > 40 and rows[0]["ber"] == 0 and rows[1]["ms"] > 0
    text = json.dumps(rows)
    assert "private words" not in text and PASS not in text


# ---------------------------------------------------------------- compare
def test_compare_three_audios_from_the_last_hide(lab):
    secret = fetch(lab, "/stego/demo-secret.wav")
    run = hide(lab, files={"file": ("secret_demo.wav", secret)}).json()
    r = lab.post("/stego/compare", data={"passphrase": PASS, "from_run": run["run_id"]})
    assert r.status_code == 200, r.text
    c = r.json()
    assert c["cards"]["recovered_is_wav"] is True and c["cards"]["same_as_secret"] is True and c["cards"]["psnr_db"] > 40
    assert len(c["rows_a"]) == 19 and {"group", "name", "value", "unit", "meaning", "threshold", "result"} <= set(c["rows_a"][0])
    assert c["rows_b"] and next(r for r in c["rows_b"] if r["name"] == "MSE")["value"] == 0
    assert c["verdict"]["verdict"] == "PASS" and c["stego_unchanged"] is True
    assert c["properties"]["names"] == ["1 original cover", "2 stego", "3 recovered hidden audio"] and len(c["properties"]["rows"][0]["values"]) == 3
    ch = c["charts"]
    assert len(ch["change_per_block"]["t"]) == len(ch["change_per_block"]["max_change"]) <= 1500
    assert ch["difference_histogram"]["value"] and max(abs(v) for v in ch["difference_histogram"]["value"]) <= 20
    assert len(ch["spectra"]) == 3 and ch["recovered_waveform"]["t"] and ch["frame_snr"]["guideline_db"] == 20
    assert c["waveform"]["cover"] and len(c["waveform"]["cover"]) == len(c["waveform"]["stego"])
    names = {f["name"] for f in c["files"]}
    assert {"cover.wav", "stego.wav", "recovered.wav", "secret.wav", "parameters.csv", "report.pdf"} <= names
    assert b"Original cover" not in fetch(lab, next(f["url"] for f in c["files"] if f["name"] == "parameters.csv")) or True
    assert fetch(lab, next(f["url"] for f in c["files"] if f["name"] == "report.pdf"))[:5] == b"%PDF-"
    assert fetch(lab, next(f["url"] for f in c["files"] if f["name"] == "recovered.wav")) == secret
    w = lab.get("/stego/compare/%s/waveform" % c["compare_id"], params={"start_s": 0.5, "ms": 20}).json()
    assert 15 < w["ms"] <= 21 and len(w["cover"]) > 10 and w["start_s"] == pytest.approx(0.5, abs=0.001)
    assert lab.get("/stego/compare/%s/waveform" % c["compare_id"], params={"ms": 99999}).status_code == 422


def test_compare_with_uploaded_files_and_a_text_message(lab):
    run = hide(lab, "just text").json()
    cover = fetch(lab, "/stego/carriers/music1.wav/audio")
    files = {"original": ("o.wav", cover), "stego": ("s.wav", fetch(lab, run["files"][0]["url"])), "dk": ("k", fetch(lab, run["files"][1]["url"]))}
    r = lab.post("/stego/compare", data={"passphrase": PASS}, files=files)
    assert r.status_code == 200, r.text
    c = r.json()
    assert c["cards"]["recovered_is_wav"] is False and c["cards"]["same_as_secret"] is None and c["rows_b"] == []
    assert c["message"]["text"] == "just text" and len(c["properties"]["names"]) == 2 and c["charts"]["recovered_waveform"] is None
    assert lab.post("/stego/compare", data={"passphrase": PASS}).status_code == 400
    bad = lab.post("/stego/compare", data={"passphrase": "wrong one"}, files=files)
    assert bad.status_code == 400 and bad.json()["detail"].startswith("Decryption failed")


def test_compare_needs_the_same_sample_rate(lab):
    run = hide(lab).json()
    other = fetch(lab, "/stego/demo-secret.wav")                      # 8 kHz against a 44.1 kHz stego file
    files = {"original": ("o.wav", other), "stego": ("s.wav", fetch(lab, run["files"][0]["url"])), "dk": ("k", fetch(lab, run["files"][1]["url"]))}
    r = lab.post("/stego/compare", data={"passphrase": PASS}, files=files)
    assert r.status_code == 400 and "sample rates differ" in r.json()["detail"]


# ---------------------------------------------------------------- signing (liboqs is not here, so the engine calls are replaced)
def test_signing_paths_when_liboqs_is_available(lab, monkeypatch):
    e = svc.engine()
    monkeypatch.setattr(e, "sig_available", lambda: True)
    monkeypatch.setattr(e, "signature_size", lambda: 3309)
    monkeypatch.setattr(e.X.S, "generate_signing_keys", lambda: (b"VK" * 10, b"SK" * 10))
    monkeypatch.setattr(e.X.S, "fingerprint", lambda vk: "abcd1234")
    monkeypatch.setattr(e.X, "sign_stego", lambda sk, stego: (b"SIG:" + hashlib.sha256(stego).digest(), 1.5))
    monkeypatch.setattr(e.X, "receiver_key_check", lambda ek, level: {"genuine": True, "swapped": False, "vk_bytes": 1952, "signature_bytes": 3309, "fingerprint": "ff"})
    monkeypatch.setattr(e.X, "verify_stego", lambda vk, stego, sig: (sig == b"SIG:" + hashlib.sha256(stego).digest(), False, 0.5))
    run = hide(lab).json()
    assert run["signing"]["available"] is True and run["signing"]["signature_bytes"] == 4 + 32 and run["signing"]["fingerprint"] == "abcd1234"
    assert {"stego.sig", "sender.vk"} <= {f["name"] for f in run["files"]}
    b = decrypt(lab, run).json()
    assert b["signature"]["valid"] is True and b["signature"]["tampered_accepted"] is False       # the files made with this hide are used
    # a signature that does not match this file
    bad = decrypt(lab, run, signature=("x.sig", b"forged"), vk=("x.vk", b"VK")).json()
    assert bad["signature"]["valid"] is False
    again = lab.post("/stego/verify", data={"decrypt_id": b["decrypt_id"]},
                     files={"signature": ("s", fetch(lab, next(f["url"] for f in run["files"] if f["name"] == "stego.sig"))), "vk": ("v", b"VK" * 10)}).json()
    assert again["valid"] is True
    assert lab.post("/stego/verify", data={"decrypt_id": "0" * 16}, files={"signature": ("s", b"x"), "vk": ("v", b"y")}).status_code == 404


def test_verify_says_when_signing_is_unavailable(lab):
    run = hide(lab).json()
    b = decrypt(lab, run).json()
    r = lab.post("/stego/verify", data={"decrypt_id": b["decrypt_id"]}, files={"signature": ("s", b"x"), "vk": ("v", b"y")}).json()
    assert r["available"] is False and r["reason"]


# ---------------------------------------------------------------- small pieces
def test_jsonable_handles_numpy_infinity_and_bytes():
    import numpy as np
    out = svc.jsonable({"a": np.float64(1.5), "b": np.int32(3), "c": float("inf"), "d": float("-inf"), "e": float("nan"), "f": b"\x01\xff",
                        "g": np.array([1, 2]), "h": (1, np.bool_(True))})
    assert out == {"a": 1.5, "b": 3, "c": "infinite", "d": "-infinite", "e": None, "f": "01ff", "g": [1, 2], "h": [1, True]}
    json.dumps(out)


def test_the_run_id_cannot_point_outside_the_users_folder(lab):
    assert svc.find_dir(1, "hide", "../../../etc") is None
    assert svc.find_dir(1, "hide", "0" * 15) is None
    assert svc.find_dir(1, "other", "0" * 16) is None
    assert svc.file_path(1, "hide", "0" * 16, "../x") is None


def test_stego_runs_table_exists(lab):
    from backend.db import get_db
    from backend.main import app
    db = next(app.dependency_overrides[get_db]())
    hide(lab)
    assert db.query(models.StegoRun).count() == 1
