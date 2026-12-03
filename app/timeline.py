"""Recover timestamps for evidence lines and bucket them for the charts.

Backend findings list evidence by line number only. To chart *when* things
happened, re-read the file with the backend's own parsers (one resolver for
the whole file, exactly like analyzer.py) so SSH year inference matches.
"""

from datetime import date, timedelta
from pathlib import Path

from backend.apache_parser import parse_apache_line
from backend.ssh_parser import parse_ssh_line
from backend.timestamps import SyslogTimestampResolver

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


def line_timestamps(path, log_type, wanted):
    """Return {line_number: datetime} for the wanted line numbers."""
    resolver = SyslogTimestampResolver()
    stamps = {}
    with Path(path).expanduser().open("rb") as source:
        for number, raw in enumerate(source, start=1):
            try:
                line = raw.decode("utf-8")
                if log_type == "ssh":
                    # Parse every line: earlier records move the inferred year.
                    event = parse_ssh_line(line, number, resolver)
                    stamp = event["timestamp"] if event else None
                else:
                    if number not in wanted:
                        continue
                    stamp = parse_apache_line(line, number)["timestamp"]
            except ValueError:
                continue
            if stamp is not None and number in wanted:
                stamps[number] = stamp
    return stamps


def _label(day: date) -> str:
    return f"{day.strftime('%a')} {day.day}"


def build_timeline(result, stamps):
    """Per-day, per-hour counts of evidence lines plus the worst severity."""
    worst_line = {}
    for f in result["findings"]:
        rank = SEVERITY_RANK.get(f["severity"], 1)
        for e in f["evidence"]:
            n = e["line_number"]
            worst_line[n] = max(worst_line.get(n, 0), rank)

    dated = {n: stamps[n] for n in worst_line if n in stamps}
    if not dated:
        return {"days": [], "by_line": {}}

    first = min(s.date() for s in dated.values())
    last = max(s.date() for s in dated.values())
    days = {}
    d = first
    while d <= last:
        days[d] = {"date": d.isoformat(), "label": _label(d), "total": 0,
                   "by_hour": [0] * 24, "worst_by_hour": [0] * 24}
        d += timedelta(days=1)

    for n, stamp in dated.items():
        bucket = days[stamp.date()]
        bucket["total"] += 1
        bucket["by_hour"][stamp.hour] += 1
        bucket["worst_by_hour"][stamp.hour] = max(
            bucket["worst_by_hour"][stamp.hour], worst_line[n])

    return {
        "days": list(days.values()),
        "by_line": {str(n): s.isoformat() for n, s in sorted(dated.items())},
    }
