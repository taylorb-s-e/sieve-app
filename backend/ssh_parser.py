"""Extract login events from OpenSSH messages in traditional syslog."""

import re
from ipaddress import ip_address

from .timestamps import SyslogTimestampResolver


# The prefix identifies when and where a message was recorded. Capture
# the server as well as the program: different servers may share one log.
SYSLOG_LINE = re.compile(
    r"(?P<timestamp>[A-Za-z]{3} +\d{1,2} \d{2}:\d{2}:\d{2}) "
    r"(?P<server>\S+) (?P<program>[\w./-]+)(?:\[\d+\])?: (?P<message>.*)"
)

# OpenSSH can say either "for alice" or "for invalid user alice".
# Public-key messages may also include key details after "ssh2:".
LOGIN_MESSAGE = re.compile(
    r"(?P<action>Accepted|Failed) (?P<method>password|publickey) "
    r"for (?P<invalid_user>invalid user +)?(?P<username>\S+) "
    r"from (?P<source_ip>\S+) port \d+ ssh2(?::? .*)?"
)


def parse_ssh_line(line: str, line_number: int, resolver: SyslogTimestampResolver):
    """Return a login event, None for unrelated activity, or raise ValueError."""
    # Only remove the line ending. Preserve spaces in the evidence so the
    # user can compare the report with the original file.
    original_text = line.rstrip("\r\n")
    record = SYSLOG_LINE.fullmatch(original_text)
    if record is None:
        raise ValueError(f"Line {line_number}: expected a traditional syslog record.")

    # Even an unrelated December record can establish a year boundary
    # for a login that appears on the next line in January.
    timestamp = resolver.parse(record["timestamp"])

    # Authentication logs contain messages from other programs too.
    # Ignoring those is normal and shouldn't generate a parsing warning.
    if record["program"] not in ("sshd", "sshd-session"):
        return None

    message = record["message"]
    login = LOGIN_MESSAGE.fullmatch(message)

    if login is None:
        # A recognizable but incomplete login could hide relevant evidence.
        # Tell the analyzer to report it. Ordinary messages such as
        # "Connection closed" don't represent login outcomes for our rules.
        if message.startswith((
            "Accepted password ", "Failed password ",
            "Accepted publickey ", "Failed publickey ",
        )):
            raise ValueError(f"Line {line_number}: incomplete or malformed login record.")
        return None

    try:
        # Normalize IPv6 spelling so equivalent addresses group together.
        address = str(ip_address(login["source_ip"]))
    except ValueError as exc:
        raise ValueError(f"Line {line_number}: invalid source IP address.") from exc

    return {
        "timestamp": timestamp,
        "server": record["server"],
        "username": login["username"],
        "invalid_user": login["invalid_user"] is not None,
        "source_ip": address,
        "outcome": "success" if login["action"] == "Accepted" else "failure",
        "line_number": line_number,
        "original_text": original_text,
    }