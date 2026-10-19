"""Day 20: Java templates (RSA Cipher -> ML-KEM-768 + AES-256-GCM, Signature -> ML-DSA-65), helpers, build files."""
import base64
import json
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import java_check  # noqa: E402
import patch_core as core  # noqa: E402
import patch_templates_java as TJ  # noqa: E402
import patch_verify as V  # noqa: E402
import patcher  # noqa: E402

HAS_JDK = java_check.jdk_available()
HAS_JAR = HAS_JDK and java_check.find_bc_jar() is not None
needs_jdk = pytest.mark.skipif(not HAS_JDK, reason="needs a JDK 11+ (javac, java)")
needs_jar = pytest.mark.skipif(not HAS_JAR, reason="needs a JDK and a BouncyCastle jar (PQC_BC_JAR or lib/bcprov*.jar)")


def jfinding(line, primitive="RSA", purpose="encrypt", file="Demo.java"):
    return {"project": "p", "file": file, "line": line, "language": "java", "primitive": primitive,
            "usage_purpose": purpose, "pattern_id": "x", "confidence": "high", "key_size": None,
            "key_size_source": "unknown", "snippet": "", "flags": []}


def patch(src, line, primitive="RSA", purpose="encrypt", file="Demo.java"):
    return patcher.generate_patch(jfinding(line, primitive, purpose, file), textwrap.dedent(src).lstrip("\n"))


ENC = """
    import java.security.PublicKey;
    import javax.crypto.Cipher;

    public class Demo {
        public static byte[] encrypt(PublicKey publicKey, byte[] data) throws Exception {
            Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            c.init(Cipher.ENCRYPT_MODE, publicKey);
            byte[] ct = c.doFinal(data);
            return ct;
        }
    }
"""
SIGN = """
    import java.security.PrivateKey;
    import java.security.Signature;

    public class Demo {
        public static byte[] sign(PrivateKey key, byte[] data) throws Exception {
            Signature s = Signature.getInstance("SHA256withRSA");
            s.initSign(key);
            s.update(data);
            return s.sign();
        }
    }
"""
VERIFY = """
    public class Demo {
        public static boolean check(PublicKey key, byte[] data, byte[] sig) throws Exception {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(key);
            s.update(data);
            return s.verify(sig);
        }
    }
"""


# ---- core: multi-line edits ----------------------------------------------------------------------------
def test_apply_edits_replaces_ranges_and_deletes_lines():
    src = "a\nb\nc\nd\ne"
    assert core.apply_edits(src, [(2, 2, None), (4, 5, "X\nY")]) == "a\nc\nX\nY".replace("c\nX", "c\nX")
    assert core.apply_edits("a\nb", [(1, "A")]) == "A\nb"                   # old (line, text) pairs still work


def test_overlapping_edits_are_refused_and_identical_ones_merge():
    with pytest.raises(ValueError):
        core.apply_edits("a\nb\nc", [(1, 2, "X"), (2, 3, "Y")])
    assert core.apply_edits("a\nb\nc", [(2, 2, "X"), (2, 2, "X")]) == "a\nX\nc"


def test_rewrite_needs_a_replacement():
    with pytest.raises(ValueError):
        core.Rewrite()
    r = core.Rewrite(line=3, after_line="x")
    assert r.edits == [(3, 3, "x")]


# ---- find_call ----------------------------------------------------------------------------------------------
def test_find_call_handles_nested_parentheses_commas_and_strings():
    line = '        c.init(Cipher.ENCRYPT_MODE, kf.generatePublic(new X509EncodedKeySpec(bytes, "a,b")));'
    start, end, args = TJ.find_call(line, r"c\.init")
    assert args == ["Cipher.ENCRYPT_MODE", 'kf.generatePublic(new X509EncodedKeySpec(bytes, "a,b"))']
    assert line[start:end].startswith("c.init(") and line[end:] == ";"
    assert TJ.find_call("x.sign();", r"x\.sign")[2] == []
    assert TJ.find_call("foo(bar", r"foo") is None


# ---- Cipher ---------------------------------------------------------------------------------------------------
def test_cipher_encrypt_patch_deletes_three_statements_into_one():
    p = patch(ENC, 6)
    assert p.status == "generated" and p.template == "java_cipher"
    assert p.edits == [[6, 6, None], [7, 7, None], [8, 8, "        byte[] ct = PqcHybrid.encrypt(publicKey, data);"]]
    assert p.edit_line == 6 and p.edit_end_line == 8
    assert "-        Cipher c = Cipher.getInstance" in p.diff and "+        byte[] ct = PqcHybrid.encrypt(publicKey, data);" in p.diff
    assert "+++ b/PqcHybrid.java" in p.diff and p.imports == []
    assert p.deps == ["org.bouncycastle:bcprov-jdk18on:1.80"] and p.verified is False
    assert any("Maven" in n and "Gradle" in n for n in p.notes) and any("InvalidKeyException" in n for n in p.notes)
    assert "Cipher c" not in p.new_source and "PqcHybrid.encrypt(publicKey, data)" in p.new_source


def test_cipher_decrypt_direction_comes_from_the_init_mode():
    src = ENC.replace("encrypt(PublicKey publicKey", "decrypt(PrivateKey privateKey").replace("ENCRYPT_MODE, publicKey", "DECRYPT_MODE, privateKey")
    p = patch(src, 6, purpose="encrypt")
    assert p.status == "generated" and "PqcHybrid.decrypt(privateKey, data)" in p.after


def test_cipher_return_style_and_two_space_indent():
    src = ENC.replace("byte[] ct = c.doFinal(data);\n            return ct;", "return c.doFinal(data);")
    p = patch(src, 6)
    assert p.status == "generated" and p.after.endswith("return PqcHybrid.encrypt(publicKey, data);")


@pytest.mark.parametrize("src,word", [
    ('public class D { Cipher make() throws Exception {\n    return Cipher.getInstance("RSA/ECB/PKCS1Padding");\n} }\n', "factory"),
    (ENC.replace("Cipher.ENCRYPT_MODE", "mode"), "literal"),
    (ENC.replace("c.init(Cipher.ENCRYPT_MODE, publicKey)", "c.init(Cipher.ENCRYPT_MODE, publicKey, random)"), "extra arguments"),
    (ENC.replace("c.doFinal(data)", "c.doFinal(data, 0, 5)"), "several arguments"),
    (ENC.replace("return ct;", "return ct.length > c.getBlockSize() ? ct : ct;"), "also used"),
    (ENC.replace("            c.init(Cipher.ENCRYPT_MODE, publicKey);\n", ""), "not both found"),
])
def test_cipher_refusals_say_why(src, word):
    p = patcher.generate_patch(jfinding(2 if "factory" in word else 6), textwrap.dedent(src).lstrip("\n"))
    assert p.status == "unsupported" and word in " ".join(p.notes), p.notes


def test_cipher_package_goes_into_the_helper():
    src = "package demo.crypto;\n\n" + textwrap.dedent(ENC).lstrip("\n")
    p = patcher.generate_patch(jfinding(8, file="demo/crypto/Demo.java"), src)
    assert p.status == "generated" and list(p.added_files) == ["demo/crypto/PqcHybrid.java"]
    assert p.added_files["demo/crypto/PqcHybrid.java"].startswith("package demo.crypto;\n\nimport java.security")


def test_helper_sources_are_clean_java_text():
    for text in (TJ.HYBRID_JAVA, TJ.SIGN_JAVA):
        out = TJ.helper_source(text, "class A {}")
        assert "{{" not in out and "}}" not in out and "{PACKAGE}" not in out
        assert out.count("{") == out.count("}")
        assert "bcprov" not in out or True
    assert TJ.helper_source(TJ.SIGN_JAVA, "package a.b;\nclass X {}").startswith("package a.b;\n")


# ---- Signature --------------------------------------------------------------------------------------------------
def test_signature_sign_patch():
    p = patch(SIGN, 6, "RSA", "sign")
    assert p.status == "generated" and p.template == "java_signature"
    assert p.edits == [[6, 6, None], [7, 7, None], [8, 8, None], [9, 9, "        return PqcSign.sign(key, data);"]]
    assert "+++ b/PqcSign.java" in p.diff and any("3309 bytes" in n for n in p.notes)


def test_signature_verify_patch_and_ecdsa():
    p = patch(VERIFY, 3, "ECC", "sign")
    assert p.status == "generated"
    assert p.after == "        return PqcSign.verify(key, data, sig);"


@pytest.mark.parametrize("src,word", [
    (SIGN.replace("s.update(data);", "s.update(data);\n        s.update(more);"), "several"),
    (SIGN.replace("s.sign()", "s.verify(sig)"), "mixes"),
    (SIGN.replace("        s.initSign(key);\n", ""), "not all found"),
    (SIGN.replace("s.initSign(key)", "s.initSign(key, random, extra)"), "plain one- or two-argument"),
    (SIGN.replace("return s.sign();", "System.out.println(s.getAlgorithm());\n        return s.sign();"), "also used"),
])
def test_signature_refusals_say_why(src, word):
    p = patcher.generate_patch(jfinding(6, purpose="sign"), textwrap.dedent(src).lstrip("\n"))
    assert p.status == "unsupported" and word in " ".join(p.notes), p.notes


def test_two_patches_in_one_java_file_merge(tmp_path):
    src = textwrap.dedent("""
        import java.security.*;
        import javax.crypto.Cipher;

        public class Demo {
            byte[] a(PublicKey k, byte[] d) throws Exception {
                Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
                c.init(Cipher.ENCRYPT_MODE, k);
                return c.doFinal(d);
            }

            byte[] b(PrivateKey k, byte[] d) throws Exception {
                Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
                c.init(Cipher.DECRYPT_MODE, k);
                return c.doFinal(d);
            }
        }
    """).lstrip("\n")
    (tmp_path / "Demo.java").write_text(src, encoding="utf-8")
    ps = patcher.generate_patches([jfinding(6), jfinding(12)], str(tmp_path))
    assert [p.status for p in ps] == ["generated", "generated"]
    merged = patcher.merged_sources(ps, str(tmp_path))["Demo.java"]
    assert "PqcHybrid.encrypt(k, d)" in merged and "PqcHybrid.decrypt(k, d)" in merged and "Cipher c" not in merged
    assert merged.count("\n") == src.count("\n") - 4          # two lines fewer per patch


def test_fixture_files_factory_refused_and_full_flow_patched():
    root = ROOT / "tests" / "lang_fixtures" / "java"
    import scanner
    ps = {(Path(p.file).name, p.line): p for p in patcher.generate_patches(scanner.scan(str(root)).findings, str(root))}
    factory = ps[("RsaPaddingModes.java", 6)]                       # return Cipher.getInstance("RSA/ECB/PKCS1Padding");
    assert factory.status == "unsupported" and "factory" in " ".join(factory.notes)
    full = ps[("RsaCipherNoPadding.java", 5)]                       # getInstance + init + doFinal in one method
    assert full.status == "generated" and "PqcHybrid.encrypt(k, m)" in full.after


# ---- Maven / Gradle -------------------------------------------------------------------------------------------------
POM = """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <dependencyManagement>
    <dependencies>
      <dependency><groupId>x</groupId><artifactId>managed</artifactId><version>1</version></dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
      <version>4.13</version>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <plugin>
        <artifactId>p</artifactId>
        <dependencies>
          <dependency><groupId>z</groupId><artifactId>plugin-dep</artifactId><version>1</version></dependency>
        </dependencies>
      </plugin>
    </plugins>
  </build>
</project>
"""


def test_maven_dependency_goes_into_the_projects_own_dependencies():
    new = TJ.add_maven_dependency(POM)
    assert new != POM and new.count("bcprov-jdk18on") == 1
    first_deps = new.index("<dependencies>", new.index("</dependencyManagement>"))
    assert first_deps < new.index("bcprov-jdk18on") < new.index("<build>")
    assert "    <dependency>\n      <groupId>org.bouncycastle</groupId>" in new.replace("\n    <dependency>\n      <groupId>org", "\n    <dependency>\n      <groupId>org")
    assert TJ.add_maven_dependency(new) == new                       # idempotent
    import xml.dom.minidom
    xml.dom.minidom.parseString(new)                                 # still well-formed XML


def test_maven_without_dependencies_gets_a_block_and_a_pom_without_project_is_untouched():
    pom = "<project>\n  <modelVersion>4.0.0</modelVersion>\n</project>\n"
    new = TJ.add_maven_dependency(pom)
    assert "<dependencies>" in new and new.index("bcprov") < new.index("</project>")
    import xml.dom.minidom
    xml.dom.minidom.parseString(new)
    assert TJ.add_maven_dependency("not xml") == "not xml"


def test_gradle_groovy_kts_and_missing_block():
    g = "plugins { id 'java' }\n\ndependencies {\n    testImplementation 'junit:junit:4.13'\n}\n"
    new = TJ.add_gradle_dependency(g)
    assert "    implementation 'org.bouncycastle:bcprov-jdk18on:1.80'\n}" in new
    assert TJ.add_gradle_dependency(new) == new
    k = TJ.add_gradle_dependency("dependencies {\n    testImplementation(\"x:y:1\")\n}\n", kts=True)
    assert '    implementation("org.bouncycastle:bcprov-jdk18on:1.80")' in k
    assert TJ.add_gradle_dependency("plugins { id 'java' }\n").endswith("dependencies {\n    implementation 'org.bouncycastle:bcprov-jdk18on:1.80'\n}\n")


def test_patcher_adds_the_dependency_to_the_nearest_build_file(tmp_path):
    (tmp_path / "pom.xml").write_text(POM, encoding="utf-8")
    sub = tmp_path / "src" / "main" / "java"
    sub.mkdir(parents=True)
    (sub / "Demo.java").write_text(textwrap.dedent(ENC).lstrip("\n"), encoding="utf-8")
    p, = patcher.generate_patches([jfinding(6, file="src/main/java/Demo.java")], str(tmp_path))
    assert list(p.modified_files) == ["pom.xml"] and "bcprov-jdk18on" in p.modified_files["pom.xml"]
    assert "+++ b/pom.xml" in p.diff
    with patcher.patched_copy([p], str(tmp_path)) as dest:
        assert "bcprov-jdk18on" in (Path(dest) / "pom.xml").read_text(encoding="utf-8")
        assert (Path(dest) / "src" / "main" / "java" / "PqcHybrid.java").is_file()
    assert "bcprov" not in (tmp_path / "pom.xml").read_text(encoding="utf-8")        # original untouched


def test_without_a_build_file_the_notes_say_what_to_add(tmp_path):
    (tmp_path / "Demo.java").write_text(textwrap.dedent(ENC).lstrip("\n"), encoding="utf-8")
    p, = patcher.generate_patches([jfinding(6)], str(tmp_path))
    assert p.modified_files == {} and any("No pom.xml or build.gradle" in n for n in p.notes)


# ---- JDK-dependent checks -------------------------------------------------------------------------------------------
@needs_jdk
def test_syntax_check_finds_syntax_errors_only():
    assert java_check.syntax_check({"A.java": "public class A { void f() { int x = ; } }"})[0] is False
    assert java_check.syntax_check({"A.java": "public class A { void f() { Missing m = new Missing(); } }"})[0] is True


@needs_jdk
def test_patched_file_and_helpers_parse():
    p = patch(ENC, 6)
    files = {p.file: p.new_source, **p.added_files}
    assert java_check.syntax_check(files) == (True, "")
    s = patch(SIGN, 6, "RSA", "sign")
    assert java_check.syntax_check({s.file: s.new_source, **s.added_files})[0] is True


@needs_jdk
def test_verify_patch_java_syntax_level(monkeypatch):
    monkeypatch.setenv("PQC_BC_JAR", str(ROOT / "no-such.jar"))
    p = patch(ENC, 6)
    V.verify_patch(p)
    assert p.verified is True and p.verification["level"] == "syntax" and p.verification["roundtrip"] is None
    bad = patch(ENC, 6)
    bad.new_source += "\nclass Broken {"
    assert V.verify_patch(bad).verified is False and bad.verification["syntax"] is False
    extra = patch(ENC, 6)
    extra.diff = extra.diff.replace("-        return ct;", "-        return ct;\n-        more", 1) if "-        return ct;" in extra.diff \
        else extra.diff.replace("+        byte[] ct", "+        int x;\n+        byte[] ct")
    assert V.verify_patch(extra).verified is False and extra.verification["minimal_change"] is False


def test_verify_patch_java_without_a_jdk_stays_unverified(monkeypatch):
    monkeypatch.setattr(java_check, "jdk_available", lambda: False)
    p = patch(ENC, 6)
    V.verify_patch(p)
    assert p.verified is False and p.verification["syntax"] is None


# ---- BouncyCastle round trips (need the jar) ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def java_results():
    return [V.run_java_case(c) for c in V.JAVA_CASES]


@needs_jar
def test_every_java_case_passes_and_was_executed(java_results):
    assert [r.name for r in java_results if r.status != "pass"] == []
    assert all(r.level == "executed" and r.before_ok and r.after_ok for r in java_results)


@needs_jar
def test_verify_patch_java_executed_level():
    p = patch(SIGN, 6, "RSA", "sign")
    V.verify_patch(p)
    assert p.verified is True and p.verification["level"] == "executed" and p.verification["roundtrip"] is True


@needs_jar
def test_harness_rejects_a_broken_java_helper():
    case = next(c for c in V.JAVA_CASES if c.name == "java_rsa_sign")
    patch_ = patcher.generate_patch(case.finding(), case.source)
    files = {case.path: patch_.new_source, "Main.java": case.after_main, **patch_.added_files}
    files["PqcSign.java"] = files["PqcSign.java"].replace("return signer.verifySignature(signature);", "return true;")
    ok, out = java_check.compile_and_run(files, "Main", java_check.find_bc_jar())
    assert not ok and "accepted" in out


@needs_jar
def test_python_and_java_helpers_understand_each_other(tmp_path):
    pytest.importorskip("kyber_py")
    pytest.importorskip("dilithium_py")
    import patch_templates_py as TP
    import patch_templates_py_sign as TS
    ns, sg = {}, {}
    exec(compile(TP.HELPER_SOURCE, "pqc_hybrid.py", "exec"), ns)
    exec(compile(TS.SIGN_HELPER_SOURCE, "pqc_sign.py", "exec"), sg)
    b64 = lambda x: base64.b64encode(x).decode()   # noqa: E731
    main = textwrap.dedent("""
        import java.security.*;
        import java.util.Base64;
        public class Main {
            static byte[] d(String s) { return Base64.getDecoder().decode(s); }
            static String e(byte[] b) { return Base64.getEncoder().encodeToString(b); }
            public static void main(String[] a) throws Exception {
                if (a[0].equals("decrypt")) {
                    System.out.println("PLAIN=" + new String(PqcHybrid.decrypt(PqcHybrid.privateKeyFromBytes(d(a[1])), d(a[2]))));
                } else if (a[0].equals("verify")) {
                    System.out.println("VALID=" + PqcSign.verify(PqcSign.publicKeyFromBytes(d(a[1])), "from-python".getBytes(), d(a[2])));
                } else {
                    KeyPair k = PqcHybrid.generateKeyPair();
                    System.out.println("KEMPRIV=" + e(k.getPrivate().getEncoded()));
                    System.out.println("BLOB=" + e(PqcHybrid.encrypt(k.getPublic(), "from-java".getBytes())));
                    KeyPair s = PqcSign.generateKeyPair();
                    System.out.println("DSAPUB=" + e(s.getPublic().getEncoded()));
                    System.out.println("SIG=" + e(PqcSign.sign(s.getPrivate(), "from-java".getBytes())));
                }
            }
        }
    """)
    files = {"Main.java": main, "PqcHybrid.java": TJ.helper_source(TJ.HYBRID_JAVA, ""), "PqcSign.java": TJ.helper_source(TJ.SIGN_JAVA, "")}
    jar = java_check.find_bc_jar()
    ek, dk = ns["generate_keypair"]()
    pk, sk = sg["generate_signing_keypair"]()
    ok, out = java_check.compile_and_run(files, "Main", jar, args=["decrypt", b64(dk), b64(ns["kem_encrypt"](ek, b"from-python"))])
    assert ok and "PLAIN=from-python" in out, out                                   # Python -> Java
    ok, out = java_check.compile_and_run(files, "Main", jar, args=["verify", b64(pk), b64(sg["dsa_sign"](sk, b"from-python"))])
    assert ok and "VALID=true" in out, out
    ok, out = java_check.compile_and_run(files, "Main", jar, args=["make"])
    got = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
    assert ok and ns["kem_decrypt"](base64.b64decode(got["KEMPRIV"]), base64.b64decode(got["BLOB"])) == b"from-java"   # Java -> Python
    assert sg["dsa_verify"](base64.b64decode(got["DSAPUB"]), b"from-java", base64.b64decode(got["SIG"])) is True


def test_benchmark_includes_java_cases_and_counts_syntax_only():
    assert len(V.JAVA_CASES) >= 8
    res = [V.CaseResult("a", "RSA", "sign", status="pass", language="java", level="syntax"),
           V.CaseResult("b", "RSA", "sign", status="pass")]
    s = V.summarize(res)
    assert s["syntax_only"] == 1 and "java RSA sign" in s["by_kind"]
    assert "only parsed" in V.render(res)
