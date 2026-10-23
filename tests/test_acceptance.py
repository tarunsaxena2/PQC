"""Day 30: one end-to-end acceptance test. Demo repo (Python + Java + JavaScript) -> zip upload -> scan -> risk
-> purpose-aware recommendation -> patches -> every export. If this passes, the website's whole pipeline works."""
import io
import json
import os
import sys
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "src"), os.path.join(ROOT, "notebook")):
    sys.path.insert(0, p)

import risk  # noqa: E402
import scan_service as svc  # noqa: E402
from pqcweb import analysis as A  # noqa: E402

DEMO = os.path.join(ROOT, "demo", "sample_repo")
KEY = lambda m: (m["file"], m["line"], m["pattern_id"])  # noqa: E731


def demo_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for base, _dirs, files in os.walk(DEMO):
            for name in files:
                full = os.path.join(base, name)
                z.write(full, "demo-main/" + os.path.relpath(full, DEMO).replace(os.sep, "/"))
    return buf.getvalue()


class AcceptanceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = svc.scan_zip(demo_zip())
        cls.params = risk.RiskParams(sensitivity=0.5, shelf_life_years=10)
        cls.analysis = A.analyse(cls.result.findings, cls.params)
        cls.mapped = cls.analysis["mapped"]

    def test_1_scan_covers_three_languages_without_errors(self):
        self.assertEqual(self.result.errors, [])
        self.assertFalse(self.result.timed_out)
        self.assertEqual({f["language"] for f in self.result.findings}, {"python", "java", "javascript"})
        self.assertEqual(len(self.mapped), len(self.result.findings))

    def test_2_every_finding_is_scored_and_banded(self):
        for m in self.mapped:
            self.assertTrue(0 <= m["risk_score"] <= 100, m)
            self.assertIn(m["risk_band"], ("Low", "Medium", "High", "Critical"))

    def test_3_score_never_drops_when_sensitivity_rises(self):
        low = {KEY(m): m["risk_score"] for m in A.rescore(self.analysis, risk.RiskParams(sensitivity=0.1))["mapped"]}
        high = {KEY(m): m["risk_score"] for m in A.rescore(self.analysis, risk.RiskParams(sensitivity=0.9))["mapped"]}
        self.assertEqual(set(low), set(high))
        for k in low:
            self.assertGreaterEqual(high[k], low[k], k)
        self.assertTrue(any(high[k] > low[k] for k in low), "sensitivity changed nothing")

    def test_4_recommendation_matches_purpose(self):
        signs = [m for m in self.mapped if m["usage_purpose"] == "sign" and m["family"] != "hash"
                 and m["primitive"] in ("RSA", "ECC")]
        encs = [m for m in self.mapped if m["usage_purpose"] == "encrypt" and m["primitive"] == "RSA"]
        self.assertTrue(signs and encs, "demo repo should contain a signature and an RSA encryption")
        for m in signs:
            self.assertIn("ML-DSA", m["recommendation"])
            self.assertNotIn("ML-KEM", m["recommendation"])
        for m in encs:
            self.assertIn("ML-KEM-768", m["recommendation"])
            self.assertNotIn("ML-DSA", m["recommendation"])

    def test_5_patches_exist_and_none_is_applied_to_the_repo(self):
        self.assertEqual(len(self.result.patches), len(self.result.findings))
        generated = [p for p in self.result.patches if p.status == "generated"]
        self.assertGreaterEqual(len(generated), 1)
        for p in generated:
            self.assertNotEqual(p.before, p.after)
        self.assertEqual(self.result.errors, [])

    def test_6_python_patches_are_verified_by_running_them(self):
        try:
            import kyber_py  # noqa: F401
            import dilithium_py  # noqa: F401
            import Crypto  # noqa: F401
        except ImportError as exc:
            self.skipTest("needs the PQC packages (%s)" % exc)
        import patch_export
        py = [p for p in self.result.patches if p.status == "generated" and p.file.endswith(".py")]
        self.assertTrue(py, "demo repo should have a generated Python patch")
        patch_export.verify_all(py, self.result.sources)
        for p in py:
            self.assertTrue(patch_export.is_verified(p), (p.file, patch_export.badge(p)))

    def test_7_exports_are_all_produced(self):
        import exports
        csv_text = exports.findings_csv(self.mapped)
        self.assertGreater(len(csv_text.splitlines()), len(self.mapped))
        self.assertIn("ML-DSA", csv_text)
        cbom = json.loads(exports.cbom_json(self.analysis["cbom"]))
        self.assertEqual(cbom["finding_count"], len(self.mapped))
        cdx = json.loads(exports.cyclonedx_json(self.analysis, "demo", self.params, timestamp="2026-01-01T00:00:00Z"))
        self.assertEqual((cdx["bomFormat"], cdx["specVersion"]), ("CycloneDX", "1.6"))
        self.assertTrue(cdx["components"])

    def test_8_pdf_report_contains_the_findings(self):
        try:
            import pypdf
            import reportlab  # noqa: F401
        except ImportError as exc:
            self.skipTest("needs the export packages (%s)" % exc)
        import exports
        pdf = exports.report_pdf(self.analysis, "demo", self.params)
        self.assertTrue(pdf.startswith(b"%PDF"))
        text = " ".join(page.extract_text() for page in pypdf.PdfReader(io.BytesIO(pdf)).pages)
        self.assertIn("ML-DSA", text)
        self.assertTrue(any(m["file"].split("/")[-1] in text for m in self.mapped))

    def test_9_hostile_zip_is_rejected_cleanly(self):
        import ingest
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("../evil.py", "x = 1")
        with self.assertRaises(ingest.IngestError):
            svc.scan_zip(buf.getvalue())


if __name__ == "__main__":
    unittest.main()
