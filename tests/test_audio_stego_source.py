"""audio_stego/ is the teacher's engine, copied without changes. These tests keep it that way, and keep the Stego Lab honest about it."""
import ast
import hashlib
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STEGO = os.path.join(ROOT, "audio_stego")
MANIFEST = json.load(open(os.path.join(STEGO, "SOURCE.json")))


def _module_level_imports(source):
    names = set()

    def walk(body):
        for node in body:
            if isinstance(node, ast.Import):
                names.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module.split(".")[0])
            elif isinstance(node, (ast.If, ast.Try, ast.With)):
                for field in ("body", "orelse", "finalbody"):
                    walk(getattr(node, field, []))
                for handler in getattr(node, "handlers", []):
                    walk(handler.body)
    walk(ast.parse(source).body)
    return names


def test_the_import_check_sees_what_it_should():
    assert "streamlit" in _module_level_imports("import streamlit")
    assert "streamlit" in _module_level_imports("try:\n    import streamlit\nexcept ImportError:\n    pass")
    assert "streamlit" not in _module_level_imports("def f():\n    import streamlit")


def test_every_engine_file_is_the_original_byte_for_byte():
    for rel, digest in MANIFEST["files"].items():
        data = open(os.path.join(STEGO, rel), "rb").read()
        assert hashlib.sha256(data).hexdigest() == digest, "%s was edited; if on purpose, update audio_stego/SOURCE.json" % rel


def test_no_engine_file_is_missing_and_no_stray_code_was_added():
    on_disk = set()
    for dirpath, dirs, files in os.walk(STEGO):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for n in files:
            on_disk.add(os.path.relpath(os.path.join(dirpath, n), STEGO).replace(os.sep, "/"))
    listed = set(MANIFEST["files"]) | {"SOURCE.json", "README.md"}
    assert on_disk == listed, "files not in SOURCE.json: %s; listed but missing: %s" % (sorted(on_disk - listed), sorted(listed - on_disk))


def test_the_original_streamlit_interface_was_not_brought_over():
    for name in ("stego_app.py", "app.py", "style.py", "compare_ui.py", "extras_ui.py", "overview_ui.py"):
        assert not os.path.exists(os.path.join(STEGO, "dashboard", name)), name
    # The benchmark command line tool can start the original viewer with --dashboard, importing Streamlit inside a function.
    # That is never run here. What must not happen is Streamlit being imported when a module is loaded.
    for rel in MANIFEST["files"]:
        if rel.endswith(".py") and not rel.startswith("tests/"):
            assert "streamlit" not in _module_level_imports(open(os.path.join(STEGO, rel), encoding="utf-8").read()), rel
    lines = [l.split("#")[0] for l in open(os.path.join(ROOT, "requirements-docker.txt")).read().lower().splitlines()]
    assert not any("streamlit" in l for l in lines), "the web app must not depend on Streamlit"


def test_the_source_commit_is_recorded():
    assert MANIFEST["source"] == "https://github.com/tarunsaxena2/PQC-Final" and len(MANIFEST["commit"]) == 40
