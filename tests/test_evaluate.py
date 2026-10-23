"""Day 29: evaluate.py on small synthetic repos (no network, no git)."""
import csv
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import evaluate as ev  # noqa: E402

PY = "from Crypto.PublicKey import RSA\nkey = RSA.generate(1024)\n\n\nprint('x')\n"
JAVA = ('import java.security.*;\nclass A {\n  void f() throws Exception {\n'
        '    KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n    g.initialize(2048);\n  }\n}\n')
JS = "const crypto = require('crypto');\nconst h = crypto.createHash('md5');\n"


def write(base, rel, text):
    path = os.path.join(base, *rel.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def make_corpus(tmp):
    repos_dir = os.path.join(tmp, "repos")
    write(repos_dir, "pya/app.py", PY)
    write(repos_dir, "pya/node_modules/skip.py", PY)          # must not count
    write(repos_dir, "pyb/other.py", PY)
    write(repos_dir, "jv/A.java", JAVA)
    write(repos_dir, "js1/index.js", JS)
    corpus = {"repos": [
        {"name": "pya", "language": "python", "url": "https://github.com/o/pya", "sha": "a" * 40, "recall_annotate": True},
        {"name": "pyb", "language": "python", "url": "https://github.com/o/pyb", "sha": "b" * 40},
        {"name": "jv", "language": "java", "url": "https://github.com/o/jv", "sha": "c" * 40, "recall_annotate": True},
        {"name": "js1", "language": "javascript", "url": "https://github.com/o/js1", "sha": "d" * 40, "recall_annotate": True},
    ]}
    return corpus, repos_dir


class CorpusRulesTest(unittest.TestCase):
    def test_shipped_corpus_has_right_shape(self):
        problems = ev.check_corpus(ev.load_corpus())
        self.assertFalse([p for p in problems if "no commit SHA" not in p], problems)

    def test_too_small_corpus_is_reported(self):
        problems = ev.check_corpus({"repos": [{"name": "x", "language": "python", "url": "https://github.com/o/x"}]})
        text = " ".join(problems)
        self.assertIn("need at least 20", text)
        self.assertIn("java: 0 repos", text)
        self.assertIn("web_flow", text)

    def test_loc_rules_need_measurements(self):
        corpus = ev.load_corpus()
        names = {r["name"]: 1000 for r in corpus["repos"]}
        self.assertTrue(any("500000" in p for p in ev.check_corpus(corpus, names)))
        names["cpython"] = 900_000
        self.assertFalse(any("500000" in p for p in ev.check_corpus(corpus, names)))


class ClassifyTest(unittest.TestCase):
    def test_size_class_from_loc(self):
        self.assertEqual([ev.size_class_of(n) for n in (0, 9_999, 10_000, 499_999, 500_000)],
                         ["small", "small", "medium", "medium", "large"])

    def test_classify_updates_only_changed_repos(self):
        corpus = {"repos": [{"name": "a", "size_class": "small"}, {"name": "b", "size_class": "small"},
                            {"name": "c", "size_class": "medium"}]}
        changed = ev.classify(corpus, {"a": 50_000, "b": 500, "z": 1})
        self.assertEqual(changed, [("a", "small", "medium")])
        self.assertEqual([r["size_class"] for r in corpus["repos"]], ["medium", "small", "medium"])


class MeasureTest(unittest.TestCase):
    def test_loc_ignores_blank_lines_and_skip_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            corpus, repos_dir = make_corpus(tmp)
            self.assertEqual(ev.count_loc(os.path.join(repos_dir, "pya"), "python"), 3)
            self.assertEqual(ev.count_loc(os.path.join(repos_dir, "pya"), "java"), 0)

    def test_run_writes_table_and_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            corpus, repos_dir = make_corpus(tmp)
            corpus["repos"].append({"name": "absent", "language": "java", "url": "https://github.com/o/absent"})
            eval_dir = os.path.join(tmp, "eval")
            rows, missing = ev.cmd_run(corpus, repos_dir, eval_dir, md=os.path.join(tmp, "e.md"),
                                       js=os.path.join(tmp, "e.json"))
            self.assertEqual([r["repo"] for r in rows], ["pya", "pyb", "jv", "js1"])
            self.assertEqual(missing, ["absent"])
            pya = rows[0]
            self.assertEqual(pya["language"], "python")
            self.assertGreaterEqual(pya["findings"], 1)
            self.assertIn("RSA", pya["by_primitive"])
            self.assertTrue(os.path.exists(os.path.join(eval_dir, "pya.json")))
            md = open(os.path.join(tmp, "e.md"), encoding="utf-8").read()
            self.assertIn("| pya | python |", md)
            self.assertIn("Not evaluated (not fetched): absent", md)
            data = json.load(open(os.path.join(tmp, "e.json")))
            self.assertEqual(len(data["rows"]), 4)


class SamplingTest(unittest.TestCase):
    def pools(self):
        return {"a": [{"id": "a%d" % i} for i in range(40)], "b": [{"id": "b%d" % i} for i in range(5)],
                "c": [{"id": "c%d" % i} for i in range(5)]}

    def test_size_and_determinism(self):
        one = ev.sample_findings(self.pools(), 30)
        two = ev.sample_findings(self.pools(), 30)
        self.assertEqual(len(one), 30)
        self.assertEqual(one, two)

    def test_noisy_repo_cannot_fill_the_sample(self):
        picked = ev.sample_findings(self.pools(), 30)
        names = [n for n, _ in picked]
        self.assertEqual(names.count("b"), 5)
        self.assertEqual(names.count("c"), 5)
        self.assertEqual(names.count("a"), 20)

    def test_fewer_findings_than_wanted_returns_all(self):
        self.assertEqual(len(ev.sample_findings({"a": [{"x": 1}] * 4}, 30)), 4)

    def test_sheets_are_written_with_empty_label_columns(self):
        with tempfile.TemporaryDirectory() as tmp:
            corpus, repos_dir = make_corpus(tmp)
            eval_dir, labels = os.path.join(tmp, "eval"), os.path.join(tmp, "labels")
            ev.cmd_run(corpus, repos_dir, eval_dir, md=os.path.join(tmp, "e.md"), js=os.path.join(tmp, "e.json"))
            written = ev.cmd_sample(corpus, repos_dir, eval_dir, labels)
            self.assertTrue(any(p.endswith("precision_python.csv") for p in written))
            rows = list(csv.DictReader(open(os.path.join(labels, "precision_python.csv"), encoding="utf-8")))
            self.assertGreaterEqual(len(rows), 1)
            self.assertEqual(rows[0]["is_real_crypto"], "")
            self.assertIn(">", rows[0]["context"])
            hints = open(os.path.join(labels, "recall_pya_hints.txt"), encoding="utf-8").read()
            self.assertIn("app.py:", hints)
            self.assertNotIn("node_modules", hints)
            # a recall sheet somebody already filled in is never overwritten
            sheet = os.path.join(labels, "recall_pya.csv")
            with open(sheet, "a", encoding="utf-8", newline="") as f:
                f.write("app.py,2,RSA,keygen,Uday,\n")
            ev.cmd_sample(corpus, repos_dir, eval_dir, labels)
            self.assertIn("Uday", open(sheet, encoding="utf-8").read())


class ScoringTest(unittest.TestCase):
    def test_wilson_interval(self):
        low, high = ev.wilson(27, 30)
        self.assertAlmostEqual(low, 0.74, delta=0.02)
        self.assertAlmostEqual(high, 0.97, delta=0.02)
        self.assertEqual(ev.wilson(0, 0), (0.0, 1.0))
        self.assertEqual(ev.wilson(30, 30)[1], 1.0)

    def test_precision_counts_only_judged_rows(self):
        rows = [{"language": "python", "is_real_crypto": v, "purpose_correct": p} for v, p in
                [("yes", "yes"), ("yes", "no"), ("no", ""), ("unsure", ""), ("", "")]]
        out = ev.score_precision(rows)["python"]
        self.assertEqual((out["sampled"], out["judged"], out["real"]), (5, 3, 2))
        self.assertAlmostEqual(out["precision"], 2 / 3)
        self.assertEqual((out["purpose_checked"], out["purpose_correct"]), (2, 1))
        self.assertIsNone(ev.score_precision(rows)["java"]["precision"])
        self.assertEqual(ev.score_precision(rows)["all"]["judged"], 3)

    def test_recall_matches_same_file_within_tolerance(self):
        findings = [{"file": "a.py", "line": 10}, {"file": "b.py", "line": 3}]
        truth = [{"file": "a.py", "line": "11"}, {"file": "a.py", "line": "20"}, {"file": "c.py", "line": "3"},
                 {"file": "b.py", "line": "1"}, {"file": "b.py", "line": "x"}]
        found, total, missed = ev.score_recall(truth, findings)
        self.assertEqual((found, total), (2, 4))          # the row with a non-number line is ignored
        self.assertEqual([m["file"] for m in missed], ["a.py", "c.py"])

    def test_score_end_to_end_with_filled_sheets(self):
        with tempfile.TemporaryDirectory() as tmp:
            corpus, repos_dir = make_corpus(tmp)
            eval_dir, labels = os.path.join(tmp, "eval"), os.path.join(tmp, "labels")
            ev.cmd_run(corpus, repos_dir, eval_dir, md=os.path.join(tmp, "e.md"), js=os.path.join(tmp, "e.json"))
            ev.cmd_sample(corpus, repos_dir, eval_dir, labels)
            path = os.path.join(labels, "precision_python.csv")
            rows = list(csv.DictReader(open(path, encoding="utf-8")))
            for r in rows:
                r["is_real_crypto"] = "yes"
            with open(path, "w", encoding="utf-8", newline="") as f:
                w = csv.DictWriter(f, fieldnames=ev.PRECISION_FIELDS)
                w.writeheader()
                w.writerows(rows)
            with open(os.path.join(labels, "recall_pya.csv"), "a", encoding="utf-8", newline="") as f:
                f.write("app.py,2,RSA,keygen,Uday,\napp.py,50,AES,encrypt,Uday,missed on purpose\n")
            out = ev.cmd_score(corpus, eval_dir, labels, md=os.path.join(tmp, "m.md"))
            self.assertEqual(out["precision"]["python"]["precision"], 1.0)
            self.assertEqual((out["recall"]["python"]["found"], out["recall"]["python"]["annotated"]), (1, 2))
            text = open(os.path.join(tmp, "m.md"), encoding="utf-8").read()
            self.assertIn("50.0%", text)
            self.assertIn("Overall the scanner", text)


class WebFlowTest(unittest.TestCase):
    def test_web_flow_compares_with_local_scan_and_records_errors(self):
        from src.scanner import scan

        with tempfile.TemporaryDirectory() as tmp:
            corpus, repos_dir = make_corpus(tmp)
            corpus["repos"][0]["web_flow"] = True
            corpus["repos"][2]["web_flow"] = True
            eval_dir = os.path.join(tmp, "eval")
            ev.cmd_run(corpus, repos_dir, eval_dir, md=os.path.join(tmp, "e.md"), js=os.path.join(tmp, "e.json"))

            def fake(url):
                if "/pya/" in url + "/":
                    return scan(os.path.join(repos_dir, "pya")), "o/pya@" + "a" * 7
                raise RuntimeError("repository too large")

            out = ev.cmd_web(corpus, eval_dir, os.path.join(tmp, "web.json"), scan_github=fake)
            self.assertEqual([r["status"] for r in out], ["ok", "error"])
            self.assertTrue(out[0]["same_as_local"])
            self.assertIn("too large", out[1]["error"])


class GitRetryTest(unittest.TestCase):
    def setUp(self):
        import subprocess as sp
        self.sp, self.calls = sp, []
        self._run, self._sleep = ev.subprocess.run, ev.time.sleep
        ev.time.sleep = lambda s: None

    def tearDown(self):
        ev.subprocess.run, ev.time.sleep = self._run, self._sleep

    def fake(self, outcomes):
        def run(cmd, **kw):
            self.calls.append(cmd)
            o = outcomes[min(len(self.calls) - 1, len(outcomes) - 1)]
            if o == "timeout":
                raise self.sp.TimeoutExpired(cmd, 1)
            return self.sp.CompletedProcess(cmd, o[0], o[1], o[2])
        ev.subprocess.run = run

    def test_tls_drop_is_retried_until_it_works(self):
        self.fake([(128, "", "TLS connect error"), "timeout", (0, "abc123\tHEAD\n", "")])
        res = ev._git("ls-remote", "u", retries=3)
        self.assertEqual((res.returncode, len(self.calls)), (0, 3))

    def test_repository_not_found_is_not_retried(self):
        self.fake([(128, "", "fatal: repository 'x' not found")])
        res = ev._git("ls-remote", "u", retries=3)
        self.assertEqual((res.returncode, len(self.calls)), (128, 1))

    def test_timeout_never_raises(self):
        self.fake(["timeout"])
        res = ev._git("fetch", retries=2)
        self.assertEqual((res.returncode, len(self.calls)), (124, 2))
        self.assertIn("timed out", res.stderr)

    def test_pin_keeps_going_after_a_failure(self):
        self.fake([(128, "", "TLS connect error"), (128, "", "TLS connect error"), (128, "", "TLS connect error"),
                   (0, "f" * 40 + "\tHEAD\n", "")])
        corpus = {"repos": [{"name": "a", "url": "u1"}, {"name": "b", "url": "u2"}]}
        self.assertEqual(ev.pin(corpus), 1)
        self.assertIsNone(corpus["repos"][0].get("sha"))
        self.assertEqual(corpus["repos"][1]["sha"], "f" * 40)


if __name__ == "__main__":
    unittest.main()


class SampleableTest(unittest.TestCase):
    """The precision sample leaves out test, benchmark and fixture code and files of another language."""

    def check(self, path, lang, expected):
        self.assertEqual(ev.is_sampleable({"file": path}, lang), expected, path)

    def test_normal_source_files_are_kept(self):
        self.check("jwt/algorithms.py", "python", True)
        self.check("src/main/java/com/auth0/jwt/JWT.java", "java", True)
        self.check("lib/jwa/rsa.js", "javascript", True)
        self.check("src/index.ts", "javascript", True)

    def test_test_code_is_dropped(self):
        self.check("tests/test_api.py", "python", False)
        self.check("lib/Crypto/SelfTest/Cipher/test_OFB.py", "python", False)
        self.check("pkg/foo_test.py", "python", False)
        self.check("src/test/java/org/x/RsaTest.java", "java", False)
        self.check("pkix/src/test/java/AllTests.java", "java", False)
        self.check("test/sign.js", "javascript", False)
        self.check("lib/a.spec.ts", "javascript", False)

    def test_benchmarks_and_fixtures_are_dropped(self):
        self.check("benchmark/thirdparty/minerva_attack.py", "python", False)
        self.check("tests/fixtures/sample.py", "python", False)

    def test_examples_and_type_tests_are_dropped(self):
        self.check("tap/jwks.ts", "javascript", False)
        self.check("test-d/api.ts", "javascript", False)
        self.check("cookbook/jws.mjs", "javascript", False)
        self.check("examples/tls.js", "javascript", False)
        self.check("misc/src/main/java/org/x/examples/CreateSignedMail.java", "java", False)

    def test_wrong_language_file_is_dropped(self):
        self.check("benchmark/minerva_attack.py", "javascript", False)
        self.check("tools/gen.py", "java", False)

    def test_windows_paths_work(self):
        self.check("tests\\test_api.py", "python", False)
        self.check("jwt\\algorithms.py", "python", True)

    def test_a_word_inside_a_name_is_not_a_test_dir(self):
        self.check("contest/rsa.py", "python", True)
        self.check("src/latest/keys.py", "python", True)
        self.check("src/main/java/Latest.java", "java", True)
        self.check("src/main/java/TestVectors.java", "java", False)
