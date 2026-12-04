"""Extract web requests from Apache Combined access logs."""

import re
from datetime import datetime
from ipaddress import ip_address


# Request, referrer, and browser fields can contain spaces. Splitting the
# entire line on spaces would lose the boundaries between these fields.
QUOTED_FIELD = r'"(?:[^"\\]|\\.)*"'

COMBINED_LINE = re.compile(
    r"(?P<source_ip>\S+) \S+ \S+ "
    r"\[(?P<timestamp>[^\]]+)\] "
    rf"(?P<request>{QUOTED_FIELD}) "
    r"(?P<status>[0-9]{3}) (?:[0-9]+|-) "
    rf"{QUOTED_FIELD} {QUOTED_FIELD}"
)


def parse_apache_line(line: str, line_number: int):
    original_text = line.rstrip("\r\n")
    record = COMBINED_LINE.fullmatch(original_text.rstrip(" \t"))
    if record is None:
        raise ValueError(f"Line {line_number}: expected Apache Combined format.")

    try:
        source_ip = str(ip_address(record["source_ip"]))
    except ValueError as exc:
        raise ValueError(f"Line {line_number}: invalid source IP address.") from exc

    try:
        # Apache supplies both the year and UTC offset. Use them directly.
        # %b expects English month names in the current time locale.
        timestamp = datetime.strptime(
            record["timestamp"], "%d/%b/%Y:%H:%M:%S %z"
        )
    except ValueError as exc:
        raise ValueError(f"Line {line_number}: invalid Apache timestamp.") from exc

    request = record["request"][1:-1]  # Remove the surrounding quotes.
    method = None
    request_target = None

    # Apache sometimes records "-" when it never received a full request.
    # We can still keep the timestamp, IP, response status, and evidence.
    if request != "-":
        parts = request.split()
        if len(parts) != 3 or not parts[2].startswith("HTTP/"):
            raise ValueError(f"Line {line_number}: malformed HTTP request.")
        method, request_target, _ = parts

    return {
        "timestamp": timestamp,
        "source_ip": source_ip,
        "method": method,
        "request_target": request_target,
        "status_code": int(record["status"]),
        "line_number": line_number,
        "original_text": original_text,
    }