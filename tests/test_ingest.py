"""Day 5: safe zip extraction rejects malicious archives and keeps good ones."""
import io
import os
import stat
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from ingest import IngestError, Limits, safe_extract_zip  # noqa: E402


def make_zip(members):
    """members: {name: bytes}. Returns zip bytes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members.items():
            z.writestr(name, data)
    return buf.getvalue()


def test_good_zip_extracts(tmp_path):
    data = make_zip({"proj/a.py": b"print(1)\n", "proj/sub/b.py": b"x = 2\n"})
    assert safe_extract_zip(data, tmp_path) == 2
    assert (tmp_path / "proj" / "sub" / "b.py").read_text() == "x = 2\n"


@pytest.mark.parametrize("name", ["../evil.py", "a/../../evil.py",
                                  "/etc/evil.py", "C:/evil.py", "..\\evil.py"])
def test_zip_slip_is_rejected(tmp_path, name):
    out = tmp_path / "out"
    with pytest.raises(IngestError):
        safe_extract_zip(make_zip({name: b"x"}), out)
    assert not (tmp_path / "evil.py").exists()


def test_symlink_is_rejected(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        info = zipfile.ZipInfo("link")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        z.writestr(info, "/etc/passwd")
    with pytest.raises(IngestError, match="Symlink"):
        safe_extract_zip(buf.getvalue(), tmp_path)


def test_zip_bomb_ratio_is_rejected(tmp_path):
    data = make_zip({"zeros.py": b"0" * (20 * 1024 * 1024)})      # tiny when zipped
    with pytest.raises(IngestError, match="bomb"):
        safe_extract_zip(data, tmp_path)


def test_total_unzipped_limit(tmp_path):
    data = make_zip({"a.py": os.urandom(3000), "b.py": os.urandom(3000)})
    with pytest.raises(IngestError, match="Unzipped size"):
        safe_extract_zip(data, tmp_path, Limits(max_unzipped_bytes=4000))


def test_too_many_files(tmp_path):
    data = make_zip({"f%d.py" % i: b"x" for i in range(6)})
    with pytest.raises(IngestError, match="Too many files"):
        safe_extract_zip(data, tmp_path, Limits(max_files=5))


def test_oversized_upload(tmp_path):
    data = make_zip({"a.py": b"x" * 5000})
    with pytest.raises(IngestError, match="larger than"):
        safe_extract_zip(data, tmp_path, Limits(max_zip_bytes=100))


def test_not_a_zip(tmp_path):
    with pytest.raises(IngestError, match="not a valid zip"):
        safe_extract_zip(b"this is not a zip", tmp_path)


def test_nothing_written_when_any_member_is_bad(tmp_path):
    out = tmp_path / "out"
    data = make_zip({"ok.py": b"x", "../bad.py": b"y"})
    with pytest.raises(IngestError):
        safe_extract_zip(data, out)
    assert not out.exists() or not any(out.rglob("*.py"))
