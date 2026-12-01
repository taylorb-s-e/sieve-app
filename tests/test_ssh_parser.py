import unittest

from backend.settings import AnalysisSettings
from backend.ssh_parser import parse_ssh_line
from backend.timestamps import SyslogTimestampResolver


class SSHParserTests(unittest.TestCase):
    def setUp(self):
        self.resolver = SyslogTimestampResolver(AnalysisSettings(2025))

    def test_failed_password_preserves_evidence(self):
        line = (
            "Nov 17 10:15:03 host sshd[1234]: Failed password "
            "for invalid user alice from 192.0.2.10 port 54321 ssh2"
        )

        event = parse_ssh_line(line + "\r\n", 12, self.resolver)

        self.assertEqual(event["outcome"], "failure")
        self.assertEqual(event["username"], "alice")
        self.assertEqual(event["source_ip"], "192.0.2.10")
        self.assertEqual(event["timestamp"].isoformat(), "2025-11-17T10:15:03")
        self.assertEqual(event["line_number"], 12)
        self.assertEqual(event["original_text"], line)

    def test_public_key_success_after_new_year(self):
        december = "Dec 31 23:59:50 host sshd[10]: Connection closed"
        january = (
            "Jan  1 00:00:10 host sshd-session[11]: Accepted publickey "
            "for bob from 2001:db8::1 port 50123 ssh2: ED25519 SHA256:example"
        )

        self.assertIsNone(parse_ssh_line(december, 1, self.resolver))
        event = parse_ssh_line(january, 2, self.resolver)

        self.assertEqual(event["timestamp"].year, 2026)
        self.assertEqual(event["outcome"], "success")
        self.assertEqual(event["source_ip"], "2001:db8::1")

    def test_other_program_is_ignored(self):
        line = (
            "Nov 17 10:15:03 host ssh[1]: Accepted password "
            "for alice from 192.0.2.10 port 54321 ssh2"
        )
        self.assertIsNone(parse_ssh_line(line, 3, self.resolver))

    def test_malformed_input_reports_line(self):
        lines = [
            "missing syslog prefix",
            "Nov 17 10:15:03 host sshd[1]: Failed password for alice",
            "Nov 17 10:15:03 host sshd[1]: Failed password "
            "for alice from bad-ip port 54321 ssh2",
        ]
        for line in lines:
            with self.subTest(line=line):
                with self.assertRaisesRegex(ValueError, "Line 7"):
                    parse_ssh_line(line, 7, self.resolver)