import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from app.exporter import default_filename, export_report, report_text
from backend import analyze_log

ROOT = Path(__file__).resolve().parent.parent


class ExporterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = analyze_log(ROOT / "samples" / "auth-sample.txt", "ssh")
        cls.dir = Path(tempfile.mkdtemp())

    def test_json_roundtrip(self):
        path = export_report(self.result, self.dir / "all.json", "json")
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(set(data), {"result", "exported_at", "app_version", "scope"})
        self.assertEqual(data["scope"], "all")
        self.assertEqual(data["result"], self.result)

    def test_json_single_finding(self):
        fid = self.result["findings"][1]["id"]
        data = json.loads(export_report(self.result, self.dir / "one.json", "json", fid).read_text())
        self.assertEqual(data["scope"], "finding")
        self.assertEqual([f["id"] for f in data["result"]["findings"]], [fid])

    def test_txt_contains_sections(self):
        text = report_text(self.result)
        self.assertIn("auth-sample.txt", text)
        self.assertIn("Logins (SSH)", text)
        self.assertIn("1 High", text)
        self.assertIn("#1", text)
        for heading in ("What happened", "Why it matters", "What to do next", "Skipped lines"):
            self.assertIn(heading, text)
        first = self.result["findings"][0]["evidence"][0]
        self.assertIn(f"  line {first['line_number']} | {first['text']}", text)

    def test_txt_single_finding_keeps_number(self):
        fid = self.result["findings"][2]["id"]
        text = report_text(self.result, fid)
        self.assertIn("#3", text)
        self.assertNotIn("#1 ", text)

    def test_txt_file_written(self):
        path = export_report(self.result, self.dir / "r.txt", "txt")
        self.assertTrue(path.read_text(encoding="utf-8").startswith("Sieve report"))

    def test_default_filename(self):
        self.assertEqual(default_filename(self.result, "txt", date(2026, 12, 2)),
                         "auth-sample-findings-2026-12-02.txt")

    def test_write_error_raises_oserror_cleanly(self):
        with self.assertRaises(OSError):
            export_report(self.result, self.dir / "missing" / "x.txt", "txt")


if __name__ == "__main__":
    unittest.main()
