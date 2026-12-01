import unittest

from backend.apache_parser import parse_apache_line


class ApacheParserTests(unittest.TestCase):
    def test_extracts_request_and_preserves_evidence(self):
        line = (
            '192.0.2.20 - - [17/Nov/2026:10:20:00 -0500] '
            '"GET /help?page=2 HTTP/1.1" 404 196 "-" "Example Browser"'
        )

        event = parse_apache_line(line + "\n", 12)

        self.assertEqual(event["source_ip"], "192.0.2.20")
        self.assertEqual(event["method"], "GET")
        self.assertEqual(event["request_target"], "/help?page=2")
        self.assertEqual(event["status_code"], 404)
        self.assertEqual(event["timestamp"].isoformat(), "2026-11-17T10:20:00-05:00")
        self.assertEqual(event["line_number"], 12)
        self.assertEqual(event["original_text"], line)

    def test_missing_request_keeps_status(self):
        line = '2001:db8::1 - - [17/Nov/2026:10:21:00 +0000] "-" 408 - "-" "-"'

        event = parse_apache_line(line, 13)

        self.assertEqual(event["source_ip"], "2001:db8::1")
        self.assertEqual(event["status_code"], 408)
        self.assertIsNone(event["method"])
        self.assertIsNone(event["request_target"])

    def test_bad_records_report_the_line_number(self):
        for line in (
            "incomplete line",
            'bad-ip - - [17/Nov/2026:10:20:00 +0000] "GET / HTTP/1.1" 200 1 "-" "-"',
            '192.0.2.20 - - [31/Feb/2026:10:20:00 +0000] "GET / HTTP/1.1" 200 1 "-" "-"',
            '192.0.2.20 - - [17/Nov/2026:10:20:00 +0000] "GET" 400 - "-" "-"',
        ):
            with self.subTest(line=line):
                with self.assertRaisesRegex(ValueError, "Line 14"):
                    parse_apache_line(line, 14)