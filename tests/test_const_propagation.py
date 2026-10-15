"""Day 4: constant propagation, hand-rolled RSA sizes, key_size_source values."""
import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import scanner  # noqa: E402
from const_resolver import Resolver  # noqa: E402
from finding import KEY_SIZE_SOURCES  # noqa: E402


def first_arg(code, n=0):
    tree = ast.parse(code)
    calls = [x for x in ast.walk(tree) if isinstance(x, ast.Call)]
    call = sorted(calls, key=lambda c: c.lineno)[n]
    return Resolver(tree).resolve_expr(call.args[0], call)


def test_literal():
    assert first_arg("f(2048)") == (2048, "literal")


def test_module_constant_and_arithmetic():
    assert first_arg("K = 1024\nf(K)") == (1024, "resolved_constant")
    assert first_arg("K = 2 ** 11\nf(K)") == (2048, "inferred")


def test_parameter_default_and_derived_value():
    code = "def g(size=4096):\n    half = size // 2\n    f(half)\n"
    assert first_arg(code) == (2048, "inferred")
    assert first_arg("def g(size=4096):\n    f(size)\n") == (4096, "resolved_constant")


def test_unknown_cases():
    assert first_arg("def g(n):\n    f(n)\n")[0] is None          # no default
    assert first_arg("f(unknown_name)")[0] is None
    assert first_arg("K = 1024\nK = 2048\nf(K)")[0] is None       # conflicting
    assert first_arg("def g(n=None):\n    f(n)\n")[0] is None
    assert first_arg("f(len(x))")[0] is None


def test_huge_value_is_refused():
    assert first_arg("K = 9 ** 9 ** 9\nf(K)")[0] is None


def scan_code(tmp_path, code):
    (tmp_path / "m.py").write_text(code, encoding="utf-8")
    return {f["line"]: f for f in scanner.scan(str(tmp_path)).findings}


def test_keygen_with_module_constant(tmp_path):
    code = ("from Crypto.PublicKey import RSA\n"
            "BITS = 3072\n"
            "key = RSA.generate(BITS)\n")
    f = scan_code(tmp_path, code)[3]
    assert f["key_size"] == 3072 and f["key_size_source"] == "resolved_constant"


def test_hand_rolled_rsa_primes_double_to_modulus(tmp_path):
    code = ("from Crypto.Util import number\n"
            "def make(key_size=2048):\n"
            "    half = key_size // 2\n"
            "    p = number.getPrime(half)\n")
    f = scan_code(tmp_path, code)[4]
    assert f["key_size"] == 1024 and f["modulus_bits"] == 2048
    assert f["key_size_source"] == "inferred"


def test_unresolvable_size_stays_unknown(tmp_path):
    code = ("from Crypto.PublicKey import RSA\n"
            "def make(n):\n"
            "    return RSA.generate(n)\n")
    f = scan_code(tmp_path, code)[3]
    assert f["key_size"] is None and f["key_size_source"] == "unknown"


def test_regex_size_is_never_overwritten(tmp_path):
    code = "from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n"
    f = scan_code(tmp_path, code)[2]
    assert f["key_size"] == 2048 and f["key_size_source"] == "literal"


def test_every_finding_has_valid_source_without_facts():
    """Done-when (Day 4): sizes come from the scanner alone, rest is 'unknown'."""
    targets = ROOT / "data" / "targets"
    if not targets.is_dir() or not any(targets.iterdir()):
        return
    seen = 0
    for d in sorted(p for p in targets.iterdir() if p.is_dir()):
        for f in scanner.scan(str(d)).findings:
            assert f["key_size_source"] in KEY_SIZE_SOURCES
            if f["key_size"] is None:
                assert f["key_size_source"] == "unknown"
            else:
                assert f["key_size_source"] != "unknown"
            seen += 1
    assert seen > 0
