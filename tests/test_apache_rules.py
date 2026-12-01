import unittest
from datetime import datetime, timezone

from backend.apache_rules import (
    find_directory_traversal_attempts,
    find_repeated_404s,
    find_sensitive_file_requests,
)


def request(minute, target, status=200, ip="192.0.2.10"):
    """Create a sample Apache event with the fields the web rules use."""
    return {
        "timestamp": datetime(2026, 11, 23, 10, minute, tzinfo=timezone.utc),
        "request_target": target,
        "status_code": status,
        "source_ip": ip,
    }


class WebRuleTests(unittest.TestCase):
    def test_sensitive_file_requests(self):
        events = [
            request(0, "/.env?download=1", 404),
            request(1, "/help?file=/.env"),
            request(2, "/.git/config"),
            request(3, None, 408),
        ]

        matches = find_sensitive_file_requests(events)

        self.assertEqual(matches, [events[0], events[2]])

    def test_directory_traversal_attempts(self):
        events = [
            request(0, "/docs/../private"),
            request(1, "/docs/%2e%2e/private"),
            request(2, "/docs/version..txt"),
            request(3, "/help?example=../private"),
        ]

        matches = find_directory_traversal_attempts(events)

        self.assertEqual(matches, [events[0], events[1]])

    def test_retries_for_one_missing_path_do_not_trigger(self):
        # The query changes, but the missing path is always /broken.
        events = [request(0, f"/broken?page={page}", 404) for page in range(8)]

        self.assertEqual(find_repeated_404s(events), [])

    def test_fast_404_burst(self):
        events = [
            request(0, "/a", 404),
            request(0, "/b", 404),
            request(1, "/c", 404),
            request(1, "/d", 404),
            request(2, "/e", 404),
        ]

        # The fifth distinct path falls exactly on the two-minute boundary.
        self.assertEqual(find_repeated_404s(events[:4]), [])
        self.assertEqual(find_repeated_404s(events), [events])

    def test_sustained_404_pattern(self):
        # Eight distinct paths at minutes 0, 2, 4, ..., 14.
        events = [
            request(minute, f"/missing-{minute}", 404)
            for minute in range(0, 16, 2)
        ]
        later = request(23, "/another-page", 404)

        self.assertEqual(find_repeated_404s(events[:-1]), [])
        self.assertEqual(find_repeated_404s(events + [later]), [events])

    def test_other_ips_and_successful_requests_do_not_count(self):
        events = [
            request(0, "/a", 404),
            request(0, "/b", 404),
            request(1, "/c", 404),
            request(1, "/d", 404),
            request(2, "/e", 404, ip="192.0.2.20"),
            request(2, "/f", 200),
        ]

        # The first IP has four missing paths. The second IP has one.
        self.assertEqual(find_repeated_404s(events), [])

    def test_expired_404s_do_not_count(self):
        # At minute 16, the first request is outside the 15-minute window.
        events = [
            request(minute, f"/missing-{minute}", 404)
            for minute in (0, 2, 4, 6, 8, 10, 12, 16)
        ]

        self.assertEqual(find_repeated_404s(events), [])


if __name__ == "__main__":
    unittest.main()