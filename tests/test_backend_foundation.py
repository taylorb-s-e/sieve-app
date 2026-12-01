import tempfile
import unittest
from pathlib import Path

from backend import analyze_log


class BackendFoundationTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def test_unsupported_format(self):
        path = self.folder / "example.log"
        path.touch()

        with self.assertRaises(ValueError):
            analyze_log(path, "unknown")

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            analyze_log(self.folder / "missing.log", "ssh")

    def test_directory_instead_of_file(self):
        # Windows and Linux can raise different OSError subclasses here.
        with self.assertRaises(OSError):
            analyze_log(self.folder, "ssh")

    def test_empty_file_with_spaces_in_path(self):
        path = self.folder / "empty access log.txt"
        path.touch()

        result = analyze_log(path, "apache_combined")

        self.assertEqual(result["findings"], [])
        self.assertEqual(result["warnings"], [])
        self.assertEqual(result["skipped_records"], 0)
        self.assertFalse(result["synthetic"])

    def test_bad_encoding_skips_only_the_bad_line(self):
        path = self.folder / "access.log"
        contents = (
            b"\xff\n"
            b'192.0.2.10 - - [17/Nov/2026:10:00:00 +0000] '
            b'"GET /.env HTTP/1.1" 404 12 "-" "Browser"\n'
        )
        path.write_bytes(contents)

        result = analyze_log(path, "apache_combined")

        self.assertEqual(result["skipped_records"], 1)
        self.assertEqual(result["warnings"][0]["line_number"], 1)
        self.assertEqual(result["findings"][0]["evidence"][0]["line_number"], 2)
        self.assertEqual(path.read_bytes(), contents)