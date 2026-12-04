"""Detect patterns in chronological OpenSSH login events."""

from datetime import timedelta



def _window(threshold, minutes):
    if threshold < 2 or minutes <= 0:
        raise ValueError("Use a threshold of at least 2 and a positive time window.")
    return timedelta(minutes=minutes)


def _source(event):
    # A source IP can contact multiple servers. Keep those histories separate.
    # Older test events without a server represent one unspecified server.
    return event.get("server"), event["source_ip"]


def failure_episodes(events, threshold, minutes, distinct_users=False):
    """Yield (first triggering window, whole episode) for reporting."""
    window = _window(threshold, minutes)
    by_source = {}

    for event in events:
        if event["outcome"] == "failure":
            by_source.setdefault(_source(event), []).append(event)

    for failures in by_source.values():
        group = []
        recent = []
        trigger = None

        for event in failures:
            now = event["timestamp"]

            # A gap longer than the rule's window starts a separate episode.
            # This allows an afternoon burst to get its own finding.
            if group and now - group[-1]["timestamp"] > window:
                if trigger is not None:
                    yield trigger, group
                group = []
                recent = []
                trigger = None

            group.append(event)

            # Once the episode qualifies, keep collecting its evidence.
            # The original trigger remains fixed so we can explain why it fired.
            if trigger is None:
                cutoff = now - window
                recent = [e for e in recent if e["timestamp"] >= cutoff]
                recent.append(event)

                if distinct_users:
                    count = len({e["username"] for e in recent})
                else:
                    count = len(recent)

                if count >= threshold:
                    trigger = recent.copy()

        # A file can end without a quiet gap after the last episode.
        if trigger is not None:
            yield trigger, group


def success_sequences(events, threshold, minutes):
    """Yield failures plus the success that ended each qualifying streak."""
    window = _window(threshold, minutes)
    recent = {}

    for event in events:
        # Bob's successful login cannot end Alice's streak. A success on
        # server B cannot confirm that a login succeeded on server A either.
        account = (*_source(event), event["username"])
        cutoff = event["timestamp"] - window
        failures = [e for e in recent.get(account, []) if e["timestamp"] >= cutoff]

        if event["outcome"] == "failure":
            failures.append(event)
            recent[account] = failures

        elif event["outcome"] == "success":
            # Every success ends this streak, including a normal login
            # that never reached the reporting threshold.
            recent.pop(account, None)
            if len(failures) >= threshold:
                yield failures + [event]


# Keep the return shapes used by the original individual-rule callers.
# setdefault preserves the first match; the report builder uses the
# episode functions above when it needs every match.
def find_repeated_failures(events, threshold, minutes):
    matches = {}
    for trigger, _ in failure_episodes(events, threshold, minutes):
        matches.setdefault(trigger[0]["source_ip"], trigger)
    return matches


def find_multiple_usernames(events, threshold, minutes):
    matches = {}
    for trigger, _ in failure_episodes(events, threshold, minutes, distinct_users=True):
        matches.setdefault(trigger[0]["source_ip"], trigger)
    return matches


def find_success_after_failures(events, threshold, minutes):
    matches = {}
    for sequence in success_sequences(events, threshold, minutes):
        success = sequence[-1]
        key = (success["source_ip"], success["username"])
        matches.setdefault(key, sequence)
    return matches