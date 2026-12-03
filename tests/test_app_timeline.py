import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from app.timeline import build_timeline, line_timestamps


def write(lines):
    folder = tempfile.mkdtemp()
    path = Path(folder) / "log.txt"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def ssh(stamp, user="alice"):
    return f"{stamp} host sshd[1]: Failed password for {user} from 192.0.2.10 port 5000 ssh2"


def finding(severity, lines):
    return {"severity": severity, "evidence": [{"line_number": n, "text": ""} for n in lines]}


class LineTimestampTests(unittest.TestCase):
    def test_ssh_year_rollover(self):
        path = write([ssh("Dec 31 23:59:00"), ssh("Jan  1 00:01:00")])
        stamps = line_timestamps(path, "ssh", {1, 2})
        self.assertEqual(stamps[2].year, stamps[1].year + 1)

    def test_apache_keeps_recorded_offset(self):
        line = ('192.0.2.10 - - [17/Nov/2026:10:00:00 +0200] '
                '"GET / HTTP/1.1" 200 10 "-" "x"')
        stamps = line_timestamps(write([line]), "apache_combined", {1})
        self.assertEqual(stamps[1].hour, 10)

    def test_only_wanted_lines_returned(self):
        path = write([ssh("Nov 17 10:00:00"), ssh("Nov 17 10:01:00")])
        self.assertEqual(set(line_timestamps(path, "ssh", {2})), {2})


class BuildTimelineTests(unittest.TestCase):
    def test_dedup_across_findings(self):
        stamps = {3: datetime(2026, 11, 17, 10, 0), 4: datetime(2026, 11, 17, 10, 5)}
        result = {"findings": [finding("low", [3, 4]), finding("medium", [3])]}
        days = build_timeline(result, stamps)["days"]
        self.assertEqual(days[0]["total"], 2)
        self.assertEqual(days[0]["by_hour"][10], 2)

    def test_empty_days_included(self):
        stamps = {1: datetime(2026, 11, 1, 9), 2: datetime(2026, 11, 4, 9)}
        result = {"findings": [finding("low", [1, 2])]}
        days = build_timeline(result, stamps)["days"]
        self.assertEqual([d["date"] for d in days],
                         ["2026-11-01", "2026-11-02", "2026-11-03", "2026-11-04"])
        self.assertEqual([d["total"] for d in days], [1, 0, 0, 1])
        self.assertEqual(days[0]["label"], "Sun 1")

    def test_worst_by_hour(self):
        stamps = {1: datetime(2026, 11, 17, 10, 0), 2: datetime(2026, 11, 17, 10, 30)}
        result = {"findings": [finding("high", [1]), finding("low", [2])]}
        day = build_timeline(result, stamps)["days"][0]
        self.assertEqual(day["worst_by_hour"][10], 3)
        self.assertEqual(day["worst_by_hour"][11], 0)

    def test_by_line_is_iso(self):
        stamps = {5: datetime(2026, 11, 17, 10, 0)}
        tl = build_timeline({"findings": [finding("low", [5])]}, stamps)
        self.assertEqual(tl["by_line"], {"5": "2026-11-17T10:00:00"})

    def test_no_findings(self):
        self.assertEqual(build_timeline({"findings": []}, {}), {"days": [], "by_line": {}})


if __name__ == "__main__":
    unittest.main()
