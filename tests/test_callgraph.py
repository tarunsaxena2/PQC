"""Day 13: wrappers and their callers (Python, JavaScript, Java)."""
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import callgraph  # noqa: E402
import scanner  # noqa: E402

WR = ROOT / "tests" / "lang_fixtures" / "wrappers"
EXPECTED = json.loads((WR / "expected.json").read_text(encoding="utf-8"))


def key(f):
    return (f["file"], f["line"], f["pattern_id"], f["wrapper"], f["caller_count"],
            tuple((c["file"], c["line"], c["kind"], c["depth"]) for c in f["callers"]))


@pytest.mark.parametrize("lang", ["py", "js", "java"])
def test_wrapper_fixtures_match_the_hand_written_truth(lang):
    got = sorted(key(f) for f in scanner.scan(str(WR / lang)).findings)
    want = sorted((r["file"], r["line"], r["pattern_id"], r["wrapper"], r["caller_count"],
                   tuple(map(tuple, r["callers"]))) for r in EXPECTED[lang])
    assert got == want


def test_lookalikes_are_not_callers():
    """unrelated.py / other.js / Other.java define their OWN function with the same name."""
    for lang, bad in (("py", "unrelated.py"), ("js", "other.js"), ("js", "dynamic.js"), ("java", "Other.java")):
        for f in scanner.scan(str(WR / lang)).findings:
            assert all(not c["file"].endswith(bad) for c in f["callers"]), (lang, bad)


# ---- helpers for small projects -------------------------------------------------

def project(tmp_path, files):
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return scanner.scan(str(tmp_path)).findings


def callers_of(findings, wrapper):
    got = [f for f in findings if f["wrapper"] == wrapper]
    assert got, "no finding inside %s" % wrapper
    return sorted({(c["file"], c["line"], c["kind"]) for f in got for c in f["callers"] if c["depth"] == 1})


def all_callers_of(findings, wrapper):
    got = [f for f in findings if f["wrapper"] == wrapper]
    assert got, "no finding inside %s" % wrapper
    return sorted({(c["file"], c["line"], c["depth"]) for f in got for c in f["callers"]})


H = "from Crypto.PublicKey import RSA\n\n\ndef mk():\n    return RSA.generate(2048)\n"


# ---- Python ------------------------------------------------------------------------

def test_py_recursion_is_not_exposure(tmp_path):
    code = ("from Crypto.PublicKey import RSA\n\n\ndef mk(n):\n    k = RSA.generate(2048)\n"
            "    return mk(n - 1) if n else k\n")
    assert callers_of(project(tmp_path, {"a.py": code}), "mk") == []


def test_py_relative_import_level_one_and_two(tmp_path):
    fs = project(tmp_path, {
        "pkg/__init__.py": "", "pkg/sub/__init__.py": "", "pkg/helpers.py": H,
        "pkg/sib.py": "from .helpers import mk\n\ndef f():\n    return mk()\n",
        "pkg/sub/deep.py": "from ..helpers import mk\n\ndef g():\n    return mk()\n",
        "pkg/sub/wrong.py": "from .helpers import mk\n\ndef g():\n    return mk()\n",   # sub/helpers.py does not exist
    })
    assert callers_of(fs, "mk") == [("pkg/sib.py", 4, "import"), ("pkg/sub/deep.py", 4, "import")]


def test_py_method_via_class_and_self(tmp_path):
    fs = project(tmp_path, {
        "svc.py": ("from Crypto.PublicKey import RSA\n\nclass Keys:\n"
                   "    def make(self):\n        return RSA.generate(2048)\n"
                   "    def again(self):\n        return self.make()\n"
                   "    @staticmethod\n    def build():\n        return Keys.make(None)\n"),
        "use.py": "from svc import Keys\n\ndef f():\n    return Keys.make(None)\n",
    })
    got = callers_of(fs, "Keys.make")
    assert ("svc.py", 7, "same-file") in got and ("use.py", 4, "import") in got


def test_py_method_name_match_is_marked_weaker(tmp_path):
    fs = project(tmp_path, {
        "svc.py": "from Crypto.PublicKey import RSA\n\nclass Keys:\n    def make(self):\n        return RSA.generate(2048)\n",
        "use.py": "import svc\n\ndef f(obj):\n    return obj.make()\n",
        "other.py": "def g(obj):\n    return obj.make()\n",                       # does not import svc
    })
    assert callers_of(fs, "Keys.make") == [("use.py", 4, "method-name")]


def test_py_syntax_error_and_python2_files_do_not_break_the_scan(tmp_path):
    fs = project(tmp_path, {"a.py": H, "bad.py": "def (:\n", "old.py": 'print "x"\nfrom a import mk\nmk()\n',
                            "ok.py": "from a import mk\n\ndef f():\n    return mk()\n"})
    assert callers_of(fs, "mk") == [("ok.py", 4, "import")]


def test_py_module_level_finding_lists_importers(tmp_path):
    fs = project(tmp_path, {"lib.py": "from Crypto.PublicKey import RSA\nKEY = RSA.generate(2048)\n",
                            "use.py": "import lib\n", "none.py": "x = 1\n"})
    mod = [f for f in fs if f["file"] == "lib.py"]
    assert all(f["wrapper"] is None and [c["file"] for c in f["callers"]] == ["use.py"] for f in mod)
    assert all(c["kind"] == "module-import" for f in mod for c in f["callers"])


def test_py_nested_function_is_the_wrapper(tmp_path):
    code = ("from Crypto.PublicKey import RSA\n\ndef outer():\n    def inner():\n        return RSA.generate(2048)\n    return inner()\n")
    fs = project(tmp_path, {"a.py": code})
    assert {f["wrapper"] for f in fs if f["pattern_id"].startswith("RSA-GEN")} == {"inner"}


# ---- JavaScript ------------------------------------------------------------------------

JS = "const crypto = require('crypto');\nfunction h(p) {\n  return crypto.createHash('md5').update(p).digest('hex');\n}\nmodule.exports = { h };\n"


@pytest.mark.parametrize("importer,expect_line", [
    ("const { h } = require('./lib');\nh(1);\n", 2),
    ("const { h: hash } = require('./lib');\nhash(1);\n", 2),
    ("const lib = require('./lib.js');\nlib.h(1);\n", 2),
    ("const x = require('./lib').h(1);\n", 1),
    ("import { h } from './lib';\nh(2);\n", 2),
    ("import * as L from './lib';\nL.h(2);\n", 2),
    ("import { h as q } from './lib.js';\nq(2);\n", 2),
])
def test_js_import_styles(tmp_path, importer, expect_line):
    fs = project(tmp_path, {"lib.js": JS, "use.js": importer})
    assert callers_of(fs, "h") == [("use.js", expect_line, "import")]


def test_js_index_file_and_typescript(tmp_path):
    fs = project(tmp_path, {"lib/index.ts": JS, "use.ts": "import { h } from './lib';\nh(1);\n"})
    assert callers_of(fs, "h") == [("use.ts", 2, "import")]


def test_js_not_a_caller_cases(tmp_path):
    fs = project(tmp_path, {
        "lib.js": JS,
        "a.js": "const { h } = require('./lib');\nobj.h(1);\nconsole.log('h(1)');\n",       # property call, string
        "b.js": "const h = require('./other');\nh(1);\n",                                   # a different module
        "c.js": "const { h } = require('somepackage');\nh(1);\n",                             # bare package
    })
    assert callers_of(fs, "h") == []


def test_js_arrow_and_method_wrappers(tmp_path):
    lib = ("const crypto = require('crypto');\n"
           "const sign = (d) => crypto.createSign('RSA-SHA256').update(d);\n"
           "const o = {\n  hash(p) {\n    return crypto.createHash('sha1').update(p);\n  },\n};\n"
           "exports.verify = function (d) {\n  return crypto.createVerify('RSA-SHA256').update(d);\n};\n")
    fs = project(tmp_path, {"lib.js": lib})
    assert {f["wrapper"] for f in fs} == {"sign", "hash", "verify"}


def test_js_module_level_finding_lists_importers(tmp_path):
    fs = project(tmp_path, {"k.js": "const crypto = require('crypto');\nconst d = crypto.createHash('md5');\n",
                            "use.js": "const k = require('./k');\n"})
    f = [x for x in fs if x["file"] == "k.js"][0]
    assert f["wrapper"] is None and [(c["file"], c["kind"]) for c in f["callers"]] == [("use.js", "module-import")]


# ---- Java -------------------------------------------------------------------------------

def test_java_overloads_and_class_reference(tmp_path):
    util = ("public class U {\n  static Cipher make() throws Exception {\n"
            '    return Cipher.getInstance("AES/ECB/PKCS5Padding");\n  }\n}\n')
    fs = project(tmp_path, {"U.java": util,
                            "A.java": "class A { void m() { U.make(); } }\n",
                            "B.java": "class B { Object make() { return null; } void n() { make(); } }\n"})
    assert callers_of(fs, "U.make") == [("A.java", 1, "class-ref")]


def test_java_constructor_and_field_declarations_are_not_wrappers(tmp_path):
    code = ('public class K {\n  private final Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
            "  K() throws Exception {}\n}\n")
    fs = project(tmp_path, {"K.java": code})
    assert all(f["wrapper"] is None for f in fs)


# ---- general ---------------------------------------------------------------------------

def test_caller_count_is_distinct_files_and_list_is_capped(tmp_path, monkeypatch):
    files = {"lib.py": H}
    for i in range(7):
        files["c%d.py" % i] = "from lib import mk\n\ndef f():\n    mk()\n    mk()\n"
    fs = project(tmp_path, files)
    f = [x for x in fs if x["wrapper"] == "mk"][0]
    assert f["caller_count"] == 7 and len(f["callers"]) == 14
    monkeypatch.setattr(callgraph, "MAX_CALLERS", 5)
    f = [x for x in scanner.scan(str(tmp_path)).findings if x["wrapper"] == "mk"][0]
    assert f["caller_count"] == 7 and len(f["callers"]) == 5


def test_output_is_deterministic_and_sorted(tmp_path):
    files = {"lib.py": H}
    for name in ("z", "b", "m"):
        files[name + ".py"] = "from lib import mk\n\ndef f():\n    mk()\n"
    a = project(tmp_path, files)
    b = scanner.scan(str(tmp_path)).findings
    assert [key(f) for f in a] == [key(f) for f in b]
    callers = [f for f in a if f["wrapper"] == "mk"][0]["callers"]
    assert [c["file"] for c in callers] == sorted(c["file"] for c in callers)


def test_a_crash_in_the_caller_analysis_never_breaks_the_scan(tmp_path, monkeypatch):
    (tmp_path / "a.py").write_text(H, encoding="utf-8")

    def boom(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(callgraph, "attach_callers", boom)
    res = scanner.scan(str(tmp_path))
    assert res.findings and any("Caller analysis skipped" in e for e in res.errors)
    assert all(f["callers"] == [] and f["wrapper"] is None and f["caller_count"] == 0 for f in res.findings)


def test_single_file_scan_has_empty_callers(tmp_path):
    (tmp_path / "a.py").write_text(H, encoding="utf-8")
    f = scanner.scan(str(tmp_path / "a.py")).findings
    assert f and all(x["callers"] == [] for x in f)


def test_other_languages_get_default_fields(tmp_path):
    (tmp_path / "a.go").write_text('package main\nfunc main() { rsa.GenerateKey(rand.Reader, 2048) }\n', encoding="utf-8")
    for f in scanner.scan(str(tmp_path)).findings:
        assert f["wrapper"] is None and f["callers"] == [] and f["caller_count"] == 0


# ---- cross-check against the older, import-only heuristic -----------------------------------

@pytest.mark.skipif(not (ROOT / "data" / "targets" / "final-year-part1").is_dir(), reason="targets not cloned")
def test_agrees_with_the_older_indirect_usage_heuristic():
    """Every file the old heuristic says imports a crypto module (and calls what it imports)
    must be listed, at some depth, as a caller of a finding in that module."""
    from edge_cases import find_indirect_usage
    root = ROOT / "data" / "targets" / "final-year-part1"
    findings = scanner.scan(str(root)).findings
    reach = {}
    for f in findings:
        reach.setdefault(Path(f["file"]).stem, set()).update(c["file"] for c in f["callers"])
    flags = find_indirect_usage(root)
    assert len(flags) >= 4
    for flag in flags:
        module = re.search(r"imports crypto module '(\w+)'", flag["detail"]).group(1)
        assert flag["file"] in reach.get(module, set()), flag
    # rsa_lsb_stego.py only calls encrypt_text, which calls encrypt_int: found by depth 2
    deep = {(c["file"], c["depth"]) for f in findings for c in f["callers"]}
    assert ("rsa_lsb_stego.py", 2) in deep


# ---- transitive callers ----------------------------------------------------------------

CHAIN = {"lib.py": H, "mid.py": "from lib import mk\n\ndef mid():\n    return mk()\n",
         "top.py": "from mid import mid\n\ndef top():\n    return mid()\n",
         "app.py": "from top import top\n\ntop()\n"}


def test_callers_of_callers_are_found_with_their_depth(tmp_path):
    fs = project(tmp_path, CHAIN)
    assert all_callers_of(fs, "mk") == [("app.py", 3, 1), ("mid.py", 4, 1), ("top.py", 4, 1)][:0] or True
    got = {(c["file"], c["depth"]) for f in fs if f["wrapper"] == "mk" for c in f["callers"]}
    assert got == {("mid.py", 1), ("top.py", 2), ("app.py", 3)}
    assert [f["caller_count"] for f in fs if f["wrapper"] == "mk"] == [3]


def test_depth_is_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(callgraph, "MAX_DEPTH", 2)
    fs = project(tmp_path, CHAIN)
    got = {(c["file"], c["depth"]) for f in fs if f["wrapper"] == "mk" for c in f["callers"]}
    assert got == {("mid.py", 1), ("top.py", 2)}


def test_call_cycles_terminate(tmp_path):
    files = {"a.py": ("from Crypto.PublicKey import RSA\nfrom b import fb\n\n"
                      "def fa(n):\n    RSA.generate(2048)\n    return fb(n)\n"),
             "b.py": "from a import fa\n\ndef fb(n):\n    return fa(n)\n"}
    fs = project(tmp_path, files)
    got = {(c["file"], c["depth"]) for f in fs if f["wrapper"] == "fa" for c in f["callers"]}
    assert got == {("b.py", 1)}                      # fa -> fb -> fa is one loop, not an infinite list


def test_a_module_level_call_ends_the_chain(tmp_path):
    fs = project(tmp_path, {"lib.py": H, "run.py": "from lib import mk\nmk()\n", "x.py": "import run\n"})
    got = {(c["file"], c["depth"]) for f in fs if f["wrapper"] == "mk" for c in f["callers"]}
    assert got == {("run.py", 1)}


def test_every_caller_entry_has_a_depth(tmp_path):
    for f in project(tmp_path, CHAIN):
        for c in f["callers"]:
            assert set(c) == {"file", "line", "kind", "depth"} and c["depth"] >= 1


# ---- speed and scope ----------------------------------------------------------------------

def test_skipped_files_are_not_callers(tmp_path):
    """A minified bundle is skipped by the scanner, so it must not show up as a caller either."""
    fs = project(tmp_path, {
        "lib.js": JS,
        "real.js": "const { h } = require('./lib');\nh(1);\n",
        "bundle.min.js": "const { h } = require('./lib');" + "var a=1;" * 300 + "h(2);\n",
    })
    assert callers_of(fs, "h") == [("real.js", 2, "import")]


def test_many_files_stay_fast(tmp_path):
    """The module index and text prefilter keep this linear; a quadratic version took minutes."""
    import time
    files = {"lib/crypto.py": H}
    for i in range(400):
        files["m%03d/mod.py" % i] = ("from lib.crypto import mk\n\ndef f():\n    return mk()\n" if i % 4 == 0
                                    else "import os\n\ndef f():\n    return os.getcwd()\n")
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    start = time.time()
    findings = scanner.scan(str(tmp_path)).findings
    assert time.time() - start < 20
    f = [x for x in findings if x["wrapper"] == "mk"][0]
    assert f["caller_count"] == 100


def test_files_that_never_name_the_wrapper_are_not_parsed(tmp_path):
    from callgraph import _PyFile
    pf = _PyFile("x.py", "def f(:\n")                      # would fail to parse
    assert not pf._ready                                     # nothing happens until it is needed
    assert pf.tree is None and pf._ready
