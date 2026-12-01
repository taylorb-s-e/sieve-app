"""Turn rule matches into reports that both interfaces can display."""

from .ssh_rules import failure_episodes, success_sequences
from .apache_rules import (
    find_directory_traversal_attempts,
    find_repeated_404s,
    find_sensitive_file_requests,
)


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


def login_success_findings(events, threshold=2, minutes=5):
    findings = []

    for sequence in success_sequences(events, threshold, minutes):
        success = sequence[-1]
        failure_count = len(sequence) - 1  # The final success isn't a failure.

        if failure_count >= HIGH_LOGIN_FAILURE_COUNT:
            severity = "high"
            reason = (
                "The login succeeded after many failed attempts for this account "
                "from the same IP. Verify it with the account owner."
            )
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
    findings = login_success_findings(events)

    for trigger, group in failure_episodes(events, threshold=5, minutes=5):
        findings.append(_finding(
            "SSH-FAILURES", "Repeated failed logins", "low",
            f"This episode contained {len(group)} failed login attempts. "
            f"{len(trigger)} occurred within five minutes when the rule triggered.",
            "A person or a service using an old password can cause repeated failures.",
            "Check whether a known user or service recently changed credentials.",
            group,
        ))

    for trigger, group in failure_episodes(
        events, threshold=3, minutes=5, distinct_users=True
    ):
        count = len({e["username"] for e in trigger})
        findings.append(_finding(
            "SSH-USERS", "Several accounts tried from one address", "medium",
            f"One IP had failed logins for {count} usernames in five minutes.",
            "Several people can share one address, but attempts across unrelated "
            "accounts deserve review.",
            "Check whether this is a shared address and whether the attempts were expected.",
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
        findings.append(_finding(
            "WEB-404", "Several different missing paths requested", "low",
            f"One IP made {len(group)} requests in this group that returned 404. "
            "The group reached the configured distinct-path threshold.",
            "This can indicate probing or a crawler following broken links.",
            "Review the paths for a pattern and check for broken links.",
            group,
        ))

    return findings