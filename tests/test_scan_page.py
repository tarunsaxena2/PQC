"""Day 5: the Scan page runs headless and shows a findings table."""
from tests import APPTEST_TIMEOUT  # noqa: E402
import io
import sys
import zipfile
from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PAGE = str(ROOT / "src" / "scan_page.py")


def click(at, key):
    next(b for b in at.button if b.key == key).click().run()


def test_demo_button_shows_a_table():
    at = AppTest.from_file(PAGE, default_timeout=APPTEST_TIMEOUT).run()
    assert not at.exception
    click(at, "scan_demo")
    assert not at.exception
    assert len(at.dataframe) == 1 and len(at.dataframe[0].value) > 0
    assert any(m.label == "Findings" for m in at.metric)


def test_folder_scan_and_bad_path(tmp_path):
    (tmp_path / "a.py").write_text("from Crypto.PublicKey import RSA as R\nR.generate(2048)\n")
    at = AppTest.from_file(PAGE, default_timeout=APPTEST_TIMEOUT).run()
    at.text_input(key="folder_path").set_value(str(tmp_path))
    click(at, "scan_folder")
    assert not at.exception and len(at.dataframe) == 1
    at.text_input(key="folder_path").set_value(str(tmp_path / "missing"))
    click(at, "scan_folder")
    assert not at.exception and at.warning            # clear message, no crash
