"""Turn rule matches into reports that both interfaces can display."""

from .ssh_rules import failure_episodes, success_sequences
from .apache_rules import (
    _request_path,
    find_directory_traversal_attempts,
    find_repeated_404s,
    find_sensitive_file_requests,
)
from datetime import timedelta
from collections import Counter


# A review policy chosen for this project. This number isn't a measured
# probability of compromise. A success is required for the High rating.
HIGH_LOGIN_FAILURE_COUNT = 10


def _finding(rule, title, severity, explanation, why, next_step, events,
             id_event=None):
    first = events[0]
    last = events[-1]

    # A rule name plus a source line gives a stable ID within this file,
    # even if the user sorts findings into a different display order.
    if id_event is None:
        id_event = first

    if rule.startswith("SSH-"):
        explanation += (
            " The original SSH log omits the year; "
            "the displayed year is inferred."
        )

    return {
        "id": f"{rule}-{id_event['line_number']}",
        "title": title,
        "severity": severity,
        "explanation": explanation,
        "why_it_matters": why,
        "suggested_next_step": next_step,
        "source_ip": first["source_ip"],
        "usernames": sorted({e["username"] for e in events if e.get("username")}),
        "first_seen": first["timestamp"].isoformat(),
        "last_seen": last["timestamp"].isoformat(),

        # Keep individual line numbers instead of just a start and end.
        # Unrelated entries between two matching lines must stay unhighlighted.
        "evidence": [
            {"line_number": e["line_number"], "text": e["original_text"]}
            for e in events
        ],
    }


def login_success_findings(events, threshold=2, minutes=10):
    findings = []

    for sequence in success_sequences(events, threshold, minutes):
        success = sequence[-1]
        failure_count = len(sequence) - 1  # The final success isn't a failure.

        if failure_count >= HIGH_LOGIN_FAILURE_COUNT:
            severity = "high"
            reason = (
                "The account was accessed after many failed attempts from "
                "the same IP. Verify the login with the account owner."
            )
        elif failure_count >= 5:
            severity = "medium"
            reason = "Several failed attempts preceded a successful login."
        else:
            severity = "low"
            reason = "The account owner may have corrected a typing mistake."

        findings.append(_finding(
            "SSH-SUCCESS", "Login succeeded after failed attempts", severity,
            f"{success['username']} logged in after {failure_count} failed "
            f"attempts from the same IP within {minutes} minutes.",
            reason,
            "Check whether the account owner recognizes this login.",
            sequence,
            # The success is the event that turns this sequence into a finding.
            id_event=success,
        ))

    return findings


def authentication_findings(events):
    """Build SSH findings and keep the highest priority reached per episode."""
    findings = login_success_findings(events)

    # Repeated failures: Medium at 5 in 10 minutes, High at 20 in 5 minutes.
    for _, group in failure_episodes(events, threshold=5, minutes=10):
        severity = "medium"
        explanation = (
            f"This episode contained {len(group)} failed logins. "
            "At least 5 occurred within 10 minutes from the same IP "
            "to the same server."
        )

        # Index 19 is the twentieth failure. Check each consecutive set
        # of 20 so we can catch a fast burst anywhere in the episode.
        for index in range(19, len(group)):
            first = group[index - 19]
            last = group[index]
            elapsed = last["timestamp"] - first["timestamp"]

            if elapsed <= timedelta(minutes=5):
                severity = "high"
                duration = group[-1]["timestamp"] - group[0]["timestamp"]
                explanation = (
                    f"{len(group)} failed logins from {first['source_ip']} "
                    f"to {first['server']} in {int(duration.total_seconds())} seconds. "
                    f"High priority was triggered at {last['timestamp']:%H:%M:%S}, "
                    f"when 20 failures occurred within "
                    f"{int(elapsed.total_seconds())} seconds."
                )
                break
        # Summarize only the entries the server explicitly marked "invalid user".
        invalid_counts = Counter(
            event["username"]
            for event in group
            if event.get("invalid_user", False)
        )

        if invalid_counts:
            username, attempts = invalid_counts.most_common(1)[0]
            explanation += (
                f" Usernames marked invalid by the server: {len(invalid_counts)}."
                f" Most frequent invalid username: {username} ({attempts} of "
                f"{len(group)} total failures)."
            )
        findings.append(_finding(
            "SSH-FAILURES",
            "Repeated failed logins",
            severity,
            explanation,
            "Repeated failures can indicate password guessing or a service "
            "retrying with an outdated password.",
            "Check which accounts were attempted and whether the source is expected.",
            group,
        ))

    # Distinct usernames: Medium at 3 in 10 minutes, High at 10 in 10 minutes.
    for _, group in failure_episodes(
        events, threshold=3, minutes=10, distinct_users=True
    ):
        last_seen = {}
        peak_count = 0

        for event in group:
            now = event["timestamp"]
            cutoff = now - timedelta(minutes=10)

            # Each username gets one entry. Another attempt updates its time.
            last_seen[event["username"]] = now

            # Include a username if it had any attempt in this window.
            count = sum(time >= cutoff for time in last_seen.values())
            peak_count = max(peak_count, count)

        severity = "high" if peak_count >= 10 else "medium"
        explanation = (
            f"{group[0]['source_ip']} had failed logins for {peak_count} "
            f"distinct usernames on {group[0]['server']} within a single "
            "10-minute window."
        )

        findings.append(_finding(
            "SSH-USERS",
            "Several accounts tried from one address",
            severity,
            explanation,
            "Trying several accounts in a short period can indicate account probing.",
            "Review the source address and whether these account attempts were expected.",
            group,
        ))

    return findings


def web_findings(events):
    findings = []

    for event in find_sensitive_file_requests(events):
        status = event["status_code"]

        # A successful HTTP response deserves closer review. Its status
        # alone cannot tell us what the response body actually contained.
        severity = "medium" if 200 <= status < 300 else "low"
        findings.append(_finding(
            "WEB-FILE", "Sensitive file requested", severity,
            f"The request for {event['request_target']} received HTTP {status}.",
            "This path can contain private configuration.",
            "Check what the server serves at this path.",
            [event],
        ))

    for event in find_directory_traversal_attempts(events):
        findings.append(_finding(
            "WEB-PATH", "Request contained a parent-directory step", "medium",
            f"The path used a '..' directory step. "
            f"The server returned HTTP {event['status_code']}.",
            "This can indicate an attempt to reach another directory. "
            "An ordinary relative link can produce the same pattern.",
            "Review the original request and the path the server actually served.",
            [event],
        ))

    for group in find_repeated_404s(events):
        paths = {_request_path(event) for event in group}
        elapsed = group[-1]["timestamp"] - group[0]["timestamp"]
        seconds = int(elapsed.total_seconds())

        if seconds == 0:
            duration = "within the same recorded second"
        else:
            duration = f"in {seconds} seconds"
            
        explanation = (
            f"One IP requested {len(paths)} distinct missing paths "
            f"in {seconds} seconds. "
        )

        methods = {event["method"] for event in group}
        if len(methods) == 1:
            method = group[0]["method"]
            explanation += f"All {len(group)} requests used {method} and returned 404."
        else:
            explanation += f"All {len(group)} requests returned 404."

        # Match a directory name, ignoring case. Don't count a mention
        # in the query string or in a filename such as "fckeditor-guide.html".
        if all("fckeditor" in path.lower().split("/")[:-1] for path in paths):
            explanation += " Every path contained a directory named 'fckeditor'."

        findings.append(_finding(
            "WEB-404",
            "Several different missing paths requested",
            "low",
            explanation,
            "This can indicate probing or a crawler following broken links.",
            "Review the requested paths and check whether this activity was expected.",
            group,
        ))

    return findings