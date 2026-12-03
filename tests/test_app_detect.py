import tempfile
import unittest
from pathlib import Path

from app.detect import detect_log_type

ROOT = Path(__file__).resolve().parent.parent
SSH = "Nov 17 10:00:00 host sshd[1]: Failed password for a from 192.0.2.1 port 1 ssh2"
WEB = '192.0.2.1 - - [17/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"'


def write(text, binary=False):
    path = Path(tempfile.mkdtemp()) / "f.txt"
    if binary:
        path.write_bytes(text)
    else:
        path.write_text(text, encoding="utf-8")
    return path


class DetectTests(unittest.TestCase):
    def test_detects_ssh(self):
        self.assertEqual(detect_log_type(ROOT / "samples" / "auth-sample.txt"), "ssh")

    def test_detects_apache(self):
        self.assertEqual(detect_log_type(ROOT / "samples" / "access-sample.txt"), "apache_combined")

    def test_mixed_picks_majority(self):
        self.assertEqual(detect_log_type(write("\n".join([WEB, WEB, WEB, SSH]) + "\n")), "apache_combined")

    def test_empty_file_returns_none(self):
        self.assertIsNone(detect_log_type(write("")))

    def test_garbage_returns_none(self):
        self.assertIsNone(detect_log_type(write("hello\nworld\n")))

    def test_binary_returns_none(self):
        self.assertIsNone(detect_log_type(write(bytes(range(256)) * 4, binary=True)))

    def test_non_sshd_syslog_counts_as_ssh(self):
        cron = "Nov 17 10:00:00 host CRON[5]: (root) CMD (true)"
        self.assertEqual(detect_log_type(write(cron + "\n" + cron + "\n")), "ssh")


if __name__ == "__main__":
    unittest.main()
