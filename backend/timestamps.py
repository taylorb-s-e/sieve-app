"""Interpret the local dates and times recorded in traditional syslog."""

import re
from datetime import datetime

from .settings import AnalysisSettings


# Syslog uses English month abbreviations regardless of the language
# configured on the computer running our analyzer.
MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4,
    "May": 5, "Jun": 6, "Jul": 7, "Aug": 8,
    "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# A one-digit day is often padded with an extra space: "Jan  1".
TIMESTAMP_PATTERN = re.compile(
    r"([A-Z][a-z]{2}) +([0-9]{1,2}) +"
    r"([0-9]{2}):([0-9]{2}):([0-9]{2})"
)


class SyslogTimestampResolver:
    """Remember the last accepted timestamp while reading one file."""

    def __init__(self, settings=None):
        if settings is None:
            settings = AnalysisSettings()

        self.current_year = settings.starting_year
        self.previous = None

    def parse(self, timestamp_text):
        match = TIMESTAMP_PATTERN.fullmatch(timestamp_text.strip())
        if match is None:
            raise ValueError("Expected a timestamp such as 'Nov 17 10:15:03'.")

        month_name, day, hour, minute, second = match.groups()
        if month_name not in MONTHS:
            raise ValueError(f"Unknown month: {month_name}")

        month = MONTHS[month_name]
        year = self.current_year

        # In a chronological file, December followed by January is evidence
        # of a new year. A random backward jump is not enough to infer one.
        if self.previous is not None and self.previous.month == 12 and month == 1:
            year += 1

        # datetime checks the actual calendar, including leap days.
        # Keep the server's recorded clock time without assigning a time zone.
        timestamp = datetime(
            year, month, int(day), int(hour), int(minute), int(second)
        )

        if self.previous is not None and timestamp < self.previous:
            raise ValueError("Timestamp goes backward in this log.")

        # Commit the new year only after validation. An invalid "Jan 32"
        # must not advance the year for every valid line that follows it.
        self.current_year = year
        self.previous = timestamp
        return timestamp