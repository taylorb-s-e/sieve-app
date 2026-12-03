import unittest
from datetime import datetime
from pathlib import Path

from backend import analyze_log

ROOT = Path(__file__).resolve().parent.parent


def days_covered(result):
    return {datetime.fromisoformat(f["first_seen"]).date() for f in result["findings"]}


def prefixes(result):
    return {f["id"].rsplit("-", 1)[0] for f in result["findings"]}


class SampleLogTests(unittest.TestCase):
    def test_auth_sample_triggers_every_rule(self):
        result = analyze_log(ROOT / "samples" / "auth-sample.txt", "ssh")
        self.assertTrue({"SSH-SUCCESS", "SSH-FAILURES", "SSH-USERS"} <= prefixes(result))
        severities = {f["severity"] for f in result["findings"]}
        self.assertIn("high", severities)
        self.assertIn("low", severities)
        self.assertGreaterEqual(result["skipped_records"], 3)
        self.assertGreaterEqual(len(days_covered(result)), 5)

    def test_access_sample_triggers_every_rule(self):
        result = analyze_log(ROOT / "samples" / "access-sample.txt", "apache_combined")
        self.assertTrue({"WEB-FILE", "WEB-PATH", "WEB-404"} <= prefixes(result))
        severities = {f["severity"] for f in result["findings"]}
        self.assertIn("medium", severities)
        self.assertIn("low", severities)
        self.assertGreaterEqual(result["skipped_records"], 2)
        self.assertGreaterEqual(len(days_covered(result)), 3)


if __name__ == "__main__":
    unittest.main()
