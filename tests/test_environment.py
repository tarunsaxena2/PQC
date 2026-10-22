"""The packages the project needs are installed in the Python that runs the tests.

A missing package otherwise shows up far away as a skipped module, a missing button or an import error. This test
names the package and the exact command, using THIS interpreter: a `pip` from another virtual environment (a copied
venv keeps pointing at the old folder) installs somewhere else, and then everything looks installed but is not.
"""
import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
# requirements.txt name -> the name to import
IMPORT_NAMES = {"qiskit": "qiskit", "qiskit-aer": "qiskit_aer", "streamlit": "streamlit", "pandas": "pandas",
                "plotly": "plotly", "pytest": "pytest", "kyber-py": "kyber_py", "cryptography": "cryptography",
                "dilithium-py": "dilithium_py", "pycryptodome": "Crypto", "reportlab": "reportlab", "pypdf": "pypdf",
                "jsonschema": "jsonschema"}


def required_packages():
    names = []
    for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines():
        line = line.split("#")[0].strip()
        if line:
            names.append(line.replace("==", ">=").split(">=")[0].split("<")[0].split("[")[0].strip().lower())
    return names


def test_every_package_in_requirements_is_importable_here():
    missing = [n for n in required_packages() if importlib.util.find_spec(IMPORT_NAMES.get(n, n.replace("-", "_"))) is None]
    assert not missing, (
        "Missing in %s: %s\nInstall with the same interpreter that runs the tests:\n    %s -m pip install -r requirements.txt"
        % (sys.executable, ", ".join(missing), sys.executable))


def test_every_requirement_has_an_import_name():
    unknown = [n for n in required_packages() if n not in IMPORT_NAMES]
    assert not unknown, "add the import name of %s to IMPORT_NAMES" % ", ".join(unknown)


def test_the_message_names_the_package_and_the_command(monkeypatch):
    monkeypatch.setattr(sys.modules[__name__], "required_packages", lambda: ["reportlab", "package-that-is-not-installed"])
    with pytest.raises(AssertionError) as info:
        test_every_package_in_requirements_is_importable_here()
    text = str(info.value)
    assert "Missing in %s: package-that-is-not-installed" % sys.executable in text and "reportlab," not in text
    assert "%s -m pip install -r requirements.txt" % sys.executable in text
