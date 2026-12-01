import unittest
from datetime import datetime

from backend.ssh_rules import (
    find_multiple_usernames,
    find_repeated_failures,
    find_success_after_failures,
)


def login(minute, username="alice", outcome="failure", ip="192.0.2.10"):
    """Make one example event for a rule test."""
    return {
        "timestamp": datetime(2026, 11, 23, 10, minute),
        "source_ip": ip,
        "username": username,
        "outcome": outcome,
    }


class AuthRuleTests(unittest.TestCase):
    def test_repeated_failures(self):
        events = [
            login(1),                     # Too old by 10:08.
            login(3),                     # Exactly at the cutoff.
            login(4, ip="192.0.2.20"),    # Different IP.
            login(5, outcome="success"),
            login(6),
            login(8),
        ]

        matches = find_repeated_failures(events, threshold=3, minutes=5)

        print("Actual matches:", matches)

        self.assertEqual(matches, {
            "192.0.2.10": [events[0], events[1], events[4]]
        })

    def test_multiple_usernames(self):
        events = [
            login(0, "old"),               # Outside the final window.
            login(6, "alice"),
            login(7, "alice"),             # Still only one username.
            login(8, "bob"),
            login(9, "carol"),             # Third distinct username.
        ]

        matches = find_multiple_usernames(events, threshold=3, minutes=5)

        self.assertEqual(matches, {"192.0.2.10": events[1:]})

    def test_success_after_failures(self):
        events = [
            login(0),
            login(1, outcome="success"),   # Ends the first streak.
            login(2),
            login(3),
            login(4, "bob", "success"),    # Does not end Alice's streak.
            login(5, outcome="success"),
        ]

        matches = find_success_after_failures(events, threshold=2, minutes=5)

        self.assertEqual(matches, {
            ("192.0.2.10", "alice"): [events[2], events[3], events[5]]
        })