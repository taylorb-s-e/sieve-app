import json
import tempfile
import unittest
from pathlib import Path

from app import recent
from app.api import Api

ROOT = Path(__file__).resolve().parent.parent
AUTH = str(ROOT / "samples" / "auth-sample.txt")
WEB = str(ROOT / "samples" / "access-sample.txt")


def tmpdir():
    return Path(tempfile.mkdtemp())


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.api = Api(recent_store=tmpdir() / "recent.json")

    def test_file_info(self):
        info = self.api.file_info(AUTH)
        self.assertEqual(info["name"], "auth-sample.txt")
        self.assertEqual(info["guess"], "ssh")
        self.assertGreater(info["line_count"], 50)
        self.assertGreater(info["size_bytes"], 1000)

    def test_analyze_payload_shape(self):
        p = self.api.analyze(AUTH, "ssh")
        self.assertEqual(set(p), {"result", "file", "timeline", "top_sources", "stats", "all_failed"})
        self.assertGreaterEqual(len(p["timeline"]["days"]), 5)
        lines = [s["lines"] for s in p["top_sources"]]
        self.assertEqual(lines, sorted(lines, reverse=True))
        self.assertLessEqual(len(lines), 5)
        self.assertEqual(p["stats"]["people_label"], "Accounts involved")
        self.assertEqual(p["stats"]["highest"], "high")
        self.assertIn("alice", p["stats"]["people"])
        self.assertFalse(p["all_failed"])
        json.dumps(p)  # must be serializable for the bridge

    def test_top_source_worst(self):
        p = self.api.analyze(AUTH, "ssh")
        worst = {s["ip"]: s["worst"] for s in p["top_sources"]}
        self.assertEqual(worst["203.0.113.42"], 3)

    def test_apache_pages_label(self):
        p = self.api.analyze(WEB, "apache_combined")
        self.assertEqual(p["stats"]["people_label"], "Pages involved")
        self.assertIn("/.env", p["stats"]["people"])

    def test_all_lines_failed_flag(self):
        self.assertTrue(self.api.analyze(WEB, "ssh")["all_failed"])

    def test_binary_file_does_not_crash(self):
        path = tmpdir() / "pic.png"
        path.write_bytes(bytes(range(256)) * 20)
        p = self.api.analyze(str(path), "ssh")
        self.assertNotIn("error", p)
        self.assertEqual(p["result"]["findings"], [])

    def test_empty_file_payload(self):
        path = tmpdir() / "empty.txt"
        path.write_text("")
        p = self.api.analyze(str(path), "ssh")
        self.assertEqual(p["result"]["findings"], [])
        self.assertEqual(p["timeline"]["days"], [])
        self.assertIsNone(p["stats"]["span_start"])
        self.assertFalse(p["all_failed"])

    def test_missing_file_error(self):
        p = self.api.analyze(str(tmpdir() / "nope.log"), "ssh")
        self.assertIn("not found", p["error"])
        self.assertIn("not found", self.api.file_info(str(tmpdir() / "nope.log"))["error"])

    def test_bad_log_type_error(self):
        self.assertIn("error", self.api.analyze(AUTH, "windows"))

    def test_report_text_requires_analysis(self):
        self.assertIn("error", self.api.report_text(None))
        self.api.analyze(AUTH, "ssh")
        self.assertIn("What happened", self.api.report_text(None)["text"])

    def test_read_lines(self):
        self.api.analyze(AUTH, "ssh")
        lines = self.api.read_lines(2, 4)["lines"]
        self.assertEqual([l["n"] for l in lines], [2, 3, 4])

    def test_export_and_default_name(self):
        self.api.analyze(AUTH, "ssh")
        dest = tmpdir() / "x.json"
        self.assertEqual(self.api.export("json", None, str(dest))["path"], str(dest))
        json.loads(dest.read_text())
        self.assertTrue(self.api.default_export_name("txt")["name"].startswith("auth-sample-findings-"))

    def test_api_export_writes_file(self):
        result = self.api.analyze(AUTH, "ssh")["result"]
        ids = [f["id"] for f in result["findings"]]
        target = next(f for f in result["findings"] if f["id"] == "SSH-SUCCESS-40")
        number = ids.index("SSH-SUCCESS-40") + 1
        dest = tmpdir() / "one.txt"
        self.assertEqual(self.api.export("txt", "SSH-SUCCESS-40", str(dest))["path"], str(dest))
        text = dest.read_text()
        self.assertIn("What happened", text)
        self.assertIn(f"#{number}  [{target['severity'].upper()}]", text)
        self.assertNotIn("#1  [", text)
        self.assertNotIn("Skipped lines", text)

    def test_export_error_is_plain(self):
        self.api.analyze(AUTH, "ssh")
        self.assertIn("error", self.api.export("txt", None, str(tmpdir() / "no" / "x.txt")))

    def test_failed_analysis_keeps_previous_result(self):
        self.api.analyze(AUTH, "ssh")
        self.assertTrue(self.api.analyze(WEB, "ssh")["all_failed"])
        self.assertIn("auth-sample.txt", self.api.report_text(None)["text"])
        self.assertTrue(any("sshd" in l["text"] for l in self.api.read_lines(1, 40)["lines"]))
        self.assertEqual([i["path"] for i in self.api.recent()], [str(Path(AUTH).resolve())])

    def test_analyze_adds_recent(self):
        self.api.analyze(AUTH, "ssh")
        self.assertEqual(self.api.recent()[0]["name"], "auth-sample.txt")


class RecentPathTests(unittest.TestCase):
    def test_relative_and_absolute_path_share_one_recent_entry(self):
        store = tmpdir() / "r.json"
        api = Api(recent_store=store)
        api.analyze(str(Path(WEB).relative_to(Path.cwd())), "apache_combined")
        api.analyze(WEB, "apache_combined")
        self.assertEqual([i["path"] for i in recent.load_recent(store)], [str(Path(WEB).resolve())])


class RecentTests(unittest.TestCase):
    def test_recent_dedup_and_cap(self):
        store = tmpdir() / "r.json"
        for i in range(7):
            recent.add_recent(f"/tmp/f{i}.log", "ssh", store)
        items = recent.add_recent("/tmp/f3.log", "ssh", store)
        self.assertEqual(len(items), 5)
        self.assertEqual(items[0]["path"], "/tmp/f3.log")
        self.assertEqual(len({i["path"] for i in items}), 5)
        self.assertEqual(recent.load_recent(store), items)

    def test_corrupt_store_is_empty(self):
        store = tmpdir() / "r.json"
        store.write_text("{not json")
        self.assertEqual(recent.load_recent(store), [])


if __name__ == "__main__":
    unittest.main()
