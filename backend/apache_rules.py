"""Detect suspicious request patterns in Apache access events."""

from datetime import timedelta
from urllib.parse import unquote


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
    """Return evidence groups for fast or sustained distinct-path 404s."""
    if not (2 <= threshold <= slow_threshold and 0 < minutes <= slow_minutes):
        raise ValueError("Check the fast and sustained detection settings.")

    fast_window = timedelta(minutes=minutes)
    slow_window = timedelta(minutes=slow_minutes)
    recent = {}
    matches = []

    for event in events:
        if event["status_code"] != 404 or not _request_path(event):
            continue

        ip = event["source_ip"]
        now = event["timestamp"]

        # This IP's history must survive across loop iterations. Requests
        # older than the slow window can no longer contribute to either rule.
        history = [
            e for e in recent.get(ip, [])
            if e["timestamp"] >= now - slow_window
        ]
        history.append(event)
        recent[ip] = history

        # The current event is already in history, so it also appears in fast.
        fast = [e for e in history if e["timestamp"] >= now - fast_window]

        # Repeated retries for the same missing file count as one path.
        # Save the full events because a reviewer needs the original lines.
        if len({_request_path(e) for e in fast}) >= threshold:
            matches.append(fast)
        elif len({_request_path(e) for e in history}) >= slow_threshold:
            matches.append(history)
        else:
            continue

        # Start a fresh count after a match. The saved group's evidence
        # remains in matches, and a later burst can produce another finding.
        del recent[ip]

    return matches