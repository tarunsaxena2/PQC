"""Week 2, Day 1: the web scan turns both filters on, and environment variables can turn them off."""
import pytest

from backend.scan_options import web_scan_options
from src.scanner import ScanOptions

VARS = ("PQC_SKIP_TEST_DIRS", "PQC_SKIP_PYTHON_IMPORTS")


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in VARS:
        monkeypatch.delenv(name, raising=False)


def test_both_filters_are_on_for_the_web_scan_by_default():
    o = web_scan_options()
    assert isinstance(o, ScanOptions)
    assert o.skip_test_dirs is True and o.skip_python_imports is True


def test_the_engine_default_is_not_changed_by_the_web_setting():
    web_scan_options()
    assert ScanOptions().skip_test_dirs is False and ScanOptions().skip_python_imports is False


@pytest.mark.parametrize("value", ["0", "false", "False", "NO", "off", " 0 "])
def test_these_values_turn_a_filter_off(monkeypatch, value):
    monkeypatch.setenv("PQC_SKIP_TEST_DIRS", value)
    monkeypatch.setenv("PQC_SKIP_PYTHON_IMPORTS", value)
    o = web_scan_options()
    assert o.skip_test_dirs is False and o.skip_python_imports is False


@pytest.mark.parametrize("value", ["1", "true", "yes", "on", "anything"])
def test_other_values_keep_a_filter_on(monkeypatch, value):
    monkeypatch.setenv("PQC_SKIP_TEST_DIRS", value)
    assert web_scan_options().skip_test_dirs is True


def test_each_filter_has_its_own_switch(monkeypatch):
    monkeypatch.setenv("PQC_SKIP_TEST_DIRS", "0")
    o = web_scan_options()
    assert o.skip_test_dirs is False and o.skip_python_imports is True
