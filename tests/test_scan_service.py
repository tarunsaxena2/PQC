"""Day 5: scan_service ties ingest and scanner together."""
import io
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import scan_service as svc  # noqa: E402
from ingest import IngestError  # noqa: E402

CODE = ("from Crypto.PublicKey import RSA as R\n"
        "key = R.generate(2048)\n")


def zip_of(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, d in files.items():
            z.writestr(n, d)
    return buf.getvalue()


def test_scan_zip_finds_the_alias_call():
    res = svc.scan_zip(zip_of({"repo/app.py": CODE, "repo/node_modules/x.py": CODE}))
    assert res.files_scanned == 1                      # node_modules skipped
    hits = [f for f in res.findings if f["pattern_id"] == "RSA-GEN-PYCRYPTODOME"]
    assert len(hits) == 1 and hits[0]["key_size"] == 2048
    assert hits[0]["file"] == "repo/app.py"


def test_scan_zip_rejects_zip_slip():
    with pytest.raises(IngestError):
        svc.scan_zip(zip_of({"../evil.py": CODE}))


def test_scan_folder_missing_path_is_an_error_not_a_crash():
    res = svc.scan_folder(str(ROOT / "no_such_folder_xyz"))
    assert res.findings == [] and res.errors
    assert svc.scan_folder("").errors


def test_scan_folder_accepts_quoted_path(tmp_path):
    (tmp_path / "a.py").write_text(CODE)
    res = svc.scan_folder('"%s"' % tmp_path)           # pasted from Explorer
    assert res.findings


def test_rows_and_summary(tmp_path):
    (tmp_path / "a.py").write_text(CODE)
    res = svc.scan_folder(str(tmp_path))
    rows = svc.findings_rows(res.findings)
    assert set(rows[0]) == set(svc.TABLE_COLUMNS)
    s = svc.summarize(res)
    assert s["findings"] == len(res.findings) and s["by_language"] == {"python": s["findings"]}
    assert s["files_scanned"] == 1 and s["errors"] == []
