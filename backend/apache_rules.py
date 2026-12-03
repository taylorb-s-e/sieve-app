"""Detect suspicious request patterns in Apache access events."""

from datetime import timedelta
from urllib.parse import unquote
from itertools import groupby


SENSITIVE_PATHS = {"/.env", "/.git/config"}


def _request_path(event):
    # "/help?example=/.env" requested /help. Remove the query before
    # decoding so we compare the path the client actually requested.
    target = event["request_target"] or ""
    return unquote(target.partition("?")[0])


def find_sensitive_file_requests(events):
    # A 404 still provides evidence that the client requested the path.
    # The report uses the response status when explaining its significance.
    return [e for e in events if _request_path(e) in SENSITIVE_PATHS]


def find_directory_traversal_attempts(events):
    matches = []
    for event in events:
        path = _request_path(event).replace("\\", "/")

        # Look for a complete parent-directory step. A filename such as
        # "version..txt" contains dots but doesn't step up a directory.
        if ".." in path.split("/"):
            matches.append(event)
    return matches


def find_repeated_404s(events, threshold=5, minutes=2,
                       slow_threshold=8, slow_minutes=15):
    """Return groups of 404s that meet the fast or sustained path threshold."""
    if not (2 <= threshold <= slow_threshold and 0 < minutes <= slow_minutes):
        raise ValueError("Check the fast and sustained detection settings.")

    fast_window = timedelta(minutes=minutes)
    slow_window = timedelta(minutes=slow_minutes)
    recent = {}
    matches = []

    # analyzer.py already sorts Apache events by timestamp.
    for now, same_time in groupby(events, key=lambda e: e["timestamp"]):
        by_ip = {}
        for event in same_time:
            if event["status_code"] == 404 and _request_path(event):
                by_ip.setdefault(event["source_ip"], []).append(event)

        for ip, new_requests in by_ip.items():
            history = [
                e for e in recent.get(ip, [])
                if e["timestamp"] >= now - slow_window
            ]

            # Include the entire timestamp before deciding whether to report.
            history.extend(new_requests)
            fast = [e for e in history if e["timestamp"] >= now - fast_window]

            if len({_request_path(e) for e in fast}) >= threshold:
                matches.append(fast)
            elif len({_request_path(e) for e in history}) >= slow_threshold:
                matches.append(history)
            else:
                recent[ip] = history
                continue

            recent.pop(ip, None)

    return matches