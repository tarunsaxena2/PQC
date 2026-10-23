"""Day 28: a scan that runs too long stops and returns partial results instead of hanging the site."""
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from src.scanner import ScanOptions, scan  # noqa: E402
from src import scan_service  # noqa: E402

DEMO = os.path.join(ROOT, "demo", "sample_repo")


class ScanTimeoutTest(unittest.TestCase):
    def test_default_limit_is_sixty_seconds(self):
        self.assertEqual(ScanOptions().time_limit_seconds, 60.0)

    def test_normal_scan_is_not_timed_out(self):
        res = scan(DEMO)
        self.assertFalse(res.timed_out)
        self.assertGreater(len(res.findings), 0)

    def test_tiny_limit_stops_scan_with_clear_message(self):
        res = scan(DEMO, ScanOptions(time_limit_seconds=1e-9))
        self.assertTrue(res.timed_out)
        self.assertEqual(res.files_scanned, 0)
        self.assertEqual(res.files_skipped, 3)
        self.assertTrue(any("partial" in e for e in res.errors))

    def test_no_limit_when_none(self):
        res = scan(DEMO, ScanOptions(time_limit_seconds=None))
        self.assertFalse(res.timed_out)

    def test_summary_reports_timeout_flag(self):
        res = scan(DEMO, ScanOptions(time_limit_seconds=1e-9))
        self.assertTrue(scan_service.summarize(res)["timed_out"])

    def test_scan_folder_builds_patches_without_import_error(self):
        res = scan_service.scan_folder(DEMO)
        self.assertEqual(res.errors, [])
        self.assertEqual(len(res.patches), len(res.findings))


if __name__ == "__main__":
    unittest.main()
