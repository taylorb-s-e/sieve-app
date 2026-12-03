"""Write analysis results as a readable text report or as JSON."""

import json
from datetime import date, datetime
from pathlib import Path

TYPE_NAMES = {"ssh": "Logins (SSH)", "apache_combined": "Website visits (Apache)"}
SEVERITY_ORDER = ("high", "medium", "low")


def _scoped(result, finding_id):
    if finding_id is None:
        return result
    return {**result, "findings": [f for f in result["findings"] if f["id"] == finding_id]}


def _when(iso):
    return datetime.fromisoformat(iso).strftime("%b %d %Y, %H:%M:%S")


def report_text(result, finding_id=None):
    findings = result["findings"]
    numbers = {f["id"]: i for i, f in enumerate(findings, start=1)}
    chosen = _scoped(result, finding_id)["findings"]
    counts = {s: sum(f["severity"] == s for f in findings) for s in SEVERITY_ORDER}

    out = [
        "Sieve report",
        "=" * 60,
        f"File:      {Path(result['file_path']).name}",
        f"Location:  {Path(result['file_path']).parent}",
        f"Log type:  {TYPE_NAMES.get(result['log_type'], result['log_type'])}",
        f"Created:   {datetime.now().strftime('%b %d %Y, %H:%M')}",
        f"Findings:  {len(findings)} ("
        + ", ".join(f"{counts[s]} {s.title()}" for s in SEVERITY_ORDER) + ")",
        f"Skipped:   {result['skipped_records']} line(s) could not be read",
        "",
    ]
    if not findings:
        out += ["Nothing suspicious was found.", ""]

    for f in chosen:
        who = ", ".join(f["usernames"]) or "-"
        out += [
            "-" * 60,
            f"#{numbers[f['id']]}  [{f['severity'].upper()}]  {f['title']}",
            f"When:     {_when(f['first_seen'])}  to  {_when(f['last_seen'])}",
            f"From:     {f['source_ip']}",
            f"Accounts: {who}",
            "",
            "What happened",
            f"  {f['explanation']}",
            "Why it matters",
            f"  {f['why_it_matters']}",
            "What to do next",
            f"  {f['suggested_next_step']}",
            "",
            "Evidence from the log",
        ]
        out += [f"  line {e['line_number']} | {e['text']}" for e in f["evidence"]]
        out.append("")

    if result["warnings"] and finding_id is None:
        out += ["-" * 60, "Skipped lines"]
        out += [f"  line {w['line_number']}: {w['message']}" for w in result["warnings"]]
        out.append("")
    return "\n".join(out)


def export_report(result, dest, fmt, finding_id=None, app_version="1.0.0"):
    dest = Path(dest)
    if fmt == "json":
        body = json.dumps({
            "result": _scoped(result, finding_id),
            "exported_at": datetime.now().isoformat(timespec="seconds"),
            "app_version": app_version,
            "scope": "all" if finding_id is None else "finding",
        }, indent=2, ensure_ascii=False)
    elif fmt == "txt":
        body = report_text(result, finding_id)
    else:
        raise ValueError("Format must be 'txt' or 'json'.")
    with dest.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(body + "\n")
    return dest


def default_filename(result, fmt, today=None):
    today = today or date.today()
    return f"{Path(result['file_path']).stem}-findings-{today.isoformat()}.{fmt}"
