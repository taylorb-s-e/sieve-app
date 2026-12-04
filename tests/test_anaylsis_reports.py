import tempfile
import unittest
from pathlib import Path

from backend.analyzer import analyze_log


def ssh(minute, user, action):
    return (
        f"Nov 17 10:{minute:02}:00 host sshd[1]: "
        f"{action} password for {user} from 192.0.2.10 port 5000 ssh2"
    )

class AnalysisReportTests(unittest.TestCase):
    def analyze(self, lines, log_type):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample log.txt"
            text = "\n".join(lines) + "\n"
            path.write_text(text, encoding="utf-8")
            result = analyze_log(path, log_type)
            self.assertEqual(path.read_text(encoding="utf-8"), text)
            return result

    def test_ssh_highlights_and_later_success(self):

        lines = [
            ssh(0, "alice", "Failed"),     # 1
            ssh(1, "bob", "Failed"),       # 2
            ssh(1, "carol", "Failed"),     # 3
            ssh(2, "alice", "Failed"),     # 4
            ssh(3, "bob", "Failed"),       # 5
            ssh(4, "alice", "Accepted"),   # 6
            "malformed line",               # 7 — warning
            ssh(20, "alice", "Failed"),    # 8
            ssh(21, "alice", "Failed"),    # 9
            ssh(22, "alice", "Accepted"),  # 10
        ]
        result = self.analyze(lines, "ssh")
        print("Finding IDs:", [f["id"] for f in result["findings"]])
        print("Warnings:", result["warnings"])
        reports = {f["id"]: f for f in result["findings"]}

        self.assertEqual(
            set(reports),
            {"SSH-FAILURES-1", "SSH-USERS-1", "SSH-SUCCESS-6", "SSH-SUCCESS-10"},
        )
        self.assertEqual(reports["SSH-SUCCESS-6"]["severity"], "low")
        self.assertEqual(
            reports["SSH-SUCCESS-6"]["evidence"],
            [{"line_number": n, "text": lines[n - 1]} for n in (1, 4, 6)],
        )
        self.assertEqual(result["warnings"][0]["line_number"], 7)

    def test_web_reports_point_to_original_lines(self):
        def web(target, status):
            return (
                '192.0.2.10 - - [17/Nov/2026:10:00:00 +0000] '
                f'"GET {target} HTTP/1.1" {status} 10 "-" "Browser"'
            )

        lines = [
            web("/home", 200),
            web("/.env", 404),
            web("/docs/../private", 404),
            web("/a", 404),
            web("/b", 404),
            web("/c", 404),
        ]
        result = self.analyze(lines, "apache_combined")
        reports = {f["id"]: f for f in result["findings"]}

        self.assertEqual(set(reports), {"WEB-FILE-2", "WEB-PATH-3", "WEB-404-2"})
        self.assertEqual(
            [e["line_number"] for e in reports["WEB-404-2"]["evidence"]],
            [2, 3, 4, 5, 6],
        )
        self.assertEqual(result["skipped_records"], 0)

    def test_login_success_high_priority_boundary(self):
        for count, expected in [(2, "low"), (4, "low"), (5, "medium"), (9, "medium"), (10, "high")]:
            with self.subTest(failures=count):
                lines = [ssh(0, "alice", "Failed") for _ in range(count)]
                lines.append(ssh(1, "alice", "Accepted"))

                result = self.analyze(lines, "ssh")
                successes = [
                    f for f in result["findings"]
                    if f["id"].startswith("SSH-SUCCESS-")
                ]

                self.assertEqual(len(successes), 1)
                self.assertEqual(successes[0]["severity"], expected)
                self.assertEqual(len(successes[0]["evidence"]), count + 1)