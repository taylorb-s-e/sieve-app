"""Guess whether a file is an OpenSSH syslog or an Apache Combined log.

This only pre-selects a choice in the UI. The user's choice is final.
"""

from pathlib import Path

from backend.apache_parser import parse_apache_line
from backend.ssh_parser import parse_ssh_line
from backend.timestamps import SyslogTimestampResolver


def detect_log_type(path, max_lines=50):
    lines = []
    with Path(path).expanduser().open("rb") as source:
        for raw in source:
            text = raw.decode("utf-8", errors="replace")
            if text.strip():
                lines.append(text)
            if len(lines) >= max_lines:
                break

    ssh_score = web_score = 0
    resolver = SyslogTimestampResolver()
    for n, line in enumerate(lines, start=1):
        try:
            # None means a valid syslog record from another program: still SSH-style.
            parse_ssh_line(line, n, resolver)
            ssh_score += 1
        except ValueError:
            pass
        try:
            parse_apache_line(line, n)
            web_score += 1
        except ValueError:
            pass

    if ssh_score == web_score:
        return None
    return "ssh" if ssh_score > web_score else "apache_combined"
