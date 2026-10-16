"""Day 8: Java key sizes from literals, named curves, constants and other files."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import scanner  # noqa: E402
from java_detector import curve_bits, detect_java, eval_int  # noqa: E402


def one(code, pid_prefix="JAVA-KPG"):
    got = [f for f in detect_java("T.java", code) if f["pattern_id"].startswith(pid_prefix)]
    assert len(got) == 1, got
    return got[0]


def wrap(body, fields=""):
    return "class T {\n" + fields + "  void m() throws Exception {\n" + body + "\n  }\n}\n"


def test_literal_initialize_on_next_line():
    f = one(wrap('KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\ng.initialize(2048);'))
    assert (f["key_size"], f["modulus_bits"], f["key_size_source"]) == (2048, 2048, "literal")


def test_chained_initialize_and_second_argument():
    f = one(wrap('KeyPairGenerator.getInstance("RSA").initialize(4096, new SecureRandom());'))
    assert f["key_size"] == 4096


def test_each_variable_gets_its_own_initialize():
    code = wrap('KeyPairGenerator a = KeyPairGenerator.getInstance("RSA");\n'
                'KeyPairGenerator b = KeyPairGenerator.getInstance("DSA");\n'
                'a.initialize(2048);\nb.initialize(1024);')
    sizes = {f["primitive"]: f["key_size"] for f in detect_java("T.java", code)}
    assert sizes == {"RSA": 2048, "DSA": 1024}


@pytest.mark.parametrize("curve,bits", [("secp256r1", 256), ("secp384r1", 384),
                                        ("P-521", 521), ("prime256v1", 256),
                                        ("secp256k1", 256), ("brainpoolP384r1", 384)])
def test_named_curves(curve, bits):
    code = wrap('KeyPairGenerator g = KeyPairGenerator.getInstance("EC");\n'
                'g.initialize(new ECGenParameterSpec("%s"));' % curve)
    f = one(code)
    assert f["key_size"] == bits and f["modulus_bits"] is None
    assert f["key_size_source"] == "inferred"


def test_unknown_curve_stays_unknown():
    code = wrap('KeyPairGenerator g = KeyPairGenerator.getInstance("EC");\n'
                'g.initialize(new ECGenParameterSpec("mystery"));')
    assert one(code)["key_size"] is None
    assert curve_bits("mystery") is None


def test_rsa_key_gen_parameter_spec():
    code = wrap('KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n'
                'g.initialize(new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4));')
    assert one(code)["key_size"] == 3072


def test_static_final_constant_in_same_file():
    code = wrap('KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\ng.initialize(KEY_BITS);',
                "  private static final int KEY_BITS = 3072;\n")
    f = one(code)
    assert (f["key_size"], f["key_size_source"]) == (3072, "resolved_constant")
    assert f["size_basis"] == "resolved from 'KEY_BITS'"


def test_local_variable_and_arithmetic():
    code = wrap('int bits = 1 << 11;\nKeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n'
                'g.initialize(bits);')
    f = one(code)
    assert (f["key_size"], f["key_size_source"]) == (2048, "inferred")
    assert one(wrap('KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n'
                    'g.initialize(1024 * 2);'))["key_size"] == 2048


def test_method_parameter_is_unknown_not_guessed():
    code = ("class T {\n  static final int BITS = 2048;\n"
            "  void m(int BITS) throws Exception {\n"
            '    KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n'
            "    g.initialize(BITS);\n  }\n}\n")
    f = one(code)
    assert f["key_size"] is None and f["key_size_source"] == "unknown"
    code2 = wrap('KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\ng.initialize(userChoice);')
    assert one(code2)["key_size"] is None


def test_conflicting_declarations_are_unknown():
    code = wrap('KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\ng.initialize(N);',
                "  static final int N = 1024;\n  static final int N = 2048;\n")
    assert one(code)["key_size"] is None


def test_aes_key_generator_and_transformation_size():
    f = one(wrap('KeyGenerator k = KeyGenerator.getInstance("AES");\nk.init(256);'), "JAVA-KEYGEN")
    assert f["key_size"] == 256 and f["modulus_bits"] is None
    g = one(wrap('Cipher c = Cipher.getInstance("AES_128/GCM/NoPadding");'), "JAVA-CIPHER")
    assert g["key_size"] == 128


def test_implausible_sizes_are_rejected():
    for bad in ("7", "99999", "-2048"):
        f = one(wrap('KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\ng.initialize(%s);' % bad))
        assert f["key_size"] is None


def test_cross_file_constants(tmp_path):
    (tmp_path / "Config.java").write_text(
        "public final class Config {\n  public static final int RSA_BITS = 4096;\n"
        "  public static final int HALF = RSA_BITS / 2;\n}\n")
    (tmp_path / "Gen.java").write_text(
        'class Gen {\n void m() throws Exception {\n'
        '  KeyPairGenerator a = KeyPairGenerator.getInstance("RSA");\n  a.initialize(Config.RSA_BITS);\n'
        '  KeyPairGenerator b = KeyPairGenerator.getInstance("DH");\n  b.initialize(RSA_BITS);\n'
        '  KeyPairGenerator c = KeyPairGenerator.getInstance("DSA");\n  c.initialize(Config.HALF);\n }\n}\n')
    res = scanner.scan(str(tmp_path))
    sizes = {f["primitive"]: (f["key_size"], f["key_size_source"]) for f in res.findings}
    assert sizes["RSA"] == (4096, "resolved_constant")
    assert sizes["DH"] == (4096, "resolved_constant")        # unique unqualified name
    assert sizes["DSA"][0] == 2048


def test_same_name_in_two_files_is_ambiguous(tmp_path):
    (tmp_path / "A.java").write_text("class A { static final int BITS = 1024; }\n")
    (tmp_path / "B.java").write_text("class B { static final int BITS = 2048; }\n")
    (tmp_path / "Gen.java").write_text(
        'class Gen { void m() throws Exception {\n'
        ' KeyPairGenerator a = KeyPairGenerator.getInstance("RSA");\n a.initialize(BITS);\n}}\n')
    res = scanner.scan(str(tmp_path))
    rsa = [f for f in res.findings if f["primitive"] == "RSA"][0]
    assert rsa["key_size"] is None                              # never guess between 1024/2048


def test_index_is_cleared_after_a_scan(tmp_path):
    (tmp_path / "Config.java").write_text("class Config { static final int BITS = 4096; }\n")
    scanner.scan(str(tmp_path))
    code = wrap('KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\ng.initialize(Config.BITS);')
    assert one(code)["key_size"] is None                        # no leftover state


def test_expression_evaluator():
    look = lambda n: ({"A": (8, "resolved_constant")}.get(n, (None, "unknown")))
    assert eval_int("2048", look) == (2048, "literal")
    assert eval_int("A", look) == (8, "resolved_constant")
    assert eval_int("(A + 2) * 4", look) == (40, "inferred")
    assert eval_int("1 << 11", look) == (2048, "inferred")
    assert eval_int("unknown_name", look)[0] is None
    assert eval_int("A / 0", look)[0] is None
    assert eval_int("1 << 99", look)[0] is None
    assert eval_int("foo(3)", look)[0] is None
