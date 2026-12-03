"""Read one source file, run the appropriate rules, and return the result."""

from pathlib import Path

from .apache_parser import parse_apache_line
from .findings import authentication_findings, web_findings
from .ssh_parser import parse_ssh_line
from .timestamps import SyslogTimestampResolver

def link_related_findings(findings):
    """Link findings that cite at least one of the same original log lines."""
    by_line = {}
    for finding in findings:
        for entry in finding["evidence"]:
            by_line.setdefault(entry["line_number"], set()).add(finding["id"])

    for finding in findings:
        related = set()
        for entry in finding["evidence"]:
            related.update(by_line[entry["line_number"]])

        related.discard(finding["id"])  # Don't link a report to itself.
        finding["related_findings"] = sorted(related)

def analyze_log(file_path, log_type):
    if log_type not in ("ssh", "apache_combined"):
        raise ValueError("Choose OpenSSH or Apache Combined.")

    path = Path(file_path).expanduser()
    events = []
    warnings = []

    # Keep one resolver for the entire file. Creating one for each SSH line
    # would forget the previous date and break December-to-January handling.
    resolver = SyslogTimestampResolver()

    # Opening the file is outside the per-line error handler. If the
    # file can't be opened, the caller should report a failed analysis.
    with path.open("rb") as source:
        # Start at 1 so evidence matches the line numbers the user sees.
        for number, raw_line in enumerate(source, start=1):
            try:
                # Decode one line at a time. A bad byte on line 7 should
                # produce a warning for line 7 and still allow line 8 to run.
                line = raw_line.decode("utf-8")

                if log_type == "ssh":
                    event = parse_ssh_line(line, number, resolver)
                else:
                    event = parse_apache_line(line, number)

            except ValueError as exc:
                warnings.append({"line_number": number, "message": str(exc)})
                continue

            # A valid syslog entry from some other program is ordinary.
            # The SSH parser returns None so it doesn't enter the login rules.
            if event is not None:
                events.append(event)

    if log_type == "apache_combined":
        # Apache supplies the year and offset. Put requests in chronological
        # order before measuring windows; keep their original evidence numbers.
        events.sort(key=lambda e: e["timestamp"])
        findings = web_findings(events)
    else:
        # The SSH resolver validated chronology as it inferred the years.
        findings = authentication_findings(events)

    # Display findings in source order so the report is easy to follow
    # alongside the uploaded file.
    findings.sort(key=lambda f: min(e["line_number"] for e in f["evidence"]))
    link_related_findings(findings)

    return {
        "file_path": str(path),
        "log_type": log_type,
        "synthetic": False,
        "findings": findings,
        "warnings": warnings,
        "skipped_records": len(warnings),
    }