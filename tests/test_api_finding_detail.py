"""Week 2, Day 4: GET /findings/{id} returns the code around the finding and the source-to-sink chain."""
import io
import os
import zipfile

import pytest

from backend import finding_context
from tests.conftest import register

CODE = ("from Crypto.PublicKey import RSA\n"                  # 1
        "from Crypto.Cipher import PKCS1_OAEP\n"               # 2
        "\n"                                                   # 3
        "key = RSA.generate(2048)\n"                           # 4  source
        "cipher = PKCS1_OAEP.new(key)\n"                       # 5
        "other = 1\n"                                          # 6
        "def f(n, d, c):\n"                                    # 7
        "    return pow(c, d, n)\n")                           # 8  sink (decrypt)


def make_zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    return buf.getvalue()


@pytest.fixture
def scanned(api_client):
    headers = register(api_client)
    pid = api_client.post("/projects", json={"name": "p"}, headers=headers).json()["id"]
    r = api_client.post("/projects/%d/scans" % pid, headers=headers,
                        files={"file": ("p.zip", make_zip({"app/keys.py": CODE}), "application/zip")})
    sid = r.json()["id"]
    items = api_client.get("/scans/%d/findings" % sid, headers=headers).json()["items"]
    return api_client, headers, sid, {(i["line"], i["rule_id"]): i["id"] for i in items}


def detail(scanned, line, rule):
    client, headers, _, ids = scanned
    r = client.get("/findings/%d" % ids[(line, rule)], headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


def test_detail_has_a_snippet_with_the_flagged_line(scanned):
    d = detail(scanned, 4, "RSA-GEN-PYCRYPTODOME")
    ctx = d["context"]
    assert ctx["highlight_line"] == 4 and ctx["start_line"] == 1
    assert ctx["lines"][3] == "key = RSA.generate(2048)"
    assert len(ctx["lines"]) == 8                                  # the file has 8 lines; radius 5 reaches both ends


def test_a_source_lists_the_places_the_key_is_used(scanned):
    chain = detail(scanned, 4, "RSA-GEN-PYCRYPTODOME")["chain"]
    assert chain[0]["kind"] == "source" and chain[0]["line"] == 4
    assert [s["kind"] for s in chain[1:]] and all(s["kind"] == "sink" and s["line"] > 4 for s in chain[1:])


def test_a_sink_points_back_to_the_nearest_source_above_it(scanned):
    chain = detail(scanned, 8, "RSA-MODEXP")["chain"]
    assert [s["kind"] for s in chain] == ["source", "sink"]
    assert chain[0]["line"] == 4 and chain[1]["line"] == 8
    assert all(s["file"] == "app/keys.py" for s in chain)


def test_recommendation_and_contract_fields_are_still_there(scanned):
    d = detail(scanned, 4, "RSA-GEN-PYCRYPTODOME")
    assert d["recommendation"] and d["algo"] == "RSA" and d["file"] == "app/keys.py"


def test_someone_elses_finding_is_a_404(scanned):
    client, _, _, ids = scanned
    other = register(client, email="other@example.com")
    assert client.get("/findings/%d" % next(iter(ids.values())), headers=other).status_code == 404


# ---------- the pure helpers ----------

def test_read_context_refuses_paths_outside_the_folder(tmp_path):
    (tmp_path / "root").mkdir()
    (tmp_path / "root" / "a.py").write_text("x = 1\n")
    (tmp_path / "secret.txt").write_text("secret\n")
    assert finding_context.read_context(str(tmp_path / "root"), "a.py", 1)["lines"][0] == "x = 1"
    assert finding_context.read_context(str(tmp_path / "root"), "../secret.txt", 1) is None
    assert finding_context.read_context(str(tmp_path / "root"), str(tmp_path / "secret.txt"), 1) is None
    assert finding_context.read_context(str(tmp_path / "root"), "a.py", 99) is None
    assert finding_context.read_context(str(tmp_path / "root"), "missing.py", 1) is None


def test_read_context_ignores_symlinks(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (tmp_path / "outside.txt").write_text("outside\n")
    try:
        os.symlink(str(tmp_path / "outside.txt"), str(root / "link.py"))
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")
    assert finding_context.read_context(str(root), "link.py", 1) is None


def test_chain_for_an_unclear_use_is_a_single_step():
    f = {"file": "a.py", "line": 3, "usage_purpose": "unknown"}
    chain = finding_context.build_chain(f, [f])
    assert len(chain) == 1 and chain[0]["line"] == 3
