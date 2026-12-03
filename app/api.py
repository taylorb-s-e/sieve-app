"""Everything the UI can ask Python for.

Methods return plain dicts so they cross the pywebview bridge (or the dev
server) as JSON. They never raise: problems come back as {"error": "..."}
in words a non-technical user can read.
"""

import subprocess
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote

from backend import analyze_log
from backend.apache_parser import parse_apache_line

from . import recent as recent_store
from .detect import detect_log_type
from .exporter import default_filename, export_report, report_text
from .timeline import SEVERITY_RANK, build_timeline, line_timestamps

APP_VERSION = "1.0.0"
TYPES = ("ssh", "apache_combined")


def _count_lines(path):
    with path.open("rb") as fh:
        return sum(1 for _ in fh)


def _missing(path):
    return {"error": f"File not found: {Path(path).name}. It may have been moved or deleted."}


class Api:
    def __init__(self, recent_store=None):
        self._recent_store = recent_store
        self._last = None          # last backend result
        self._last_path = None
        self._window = None        # set by main.py; underscore keeps pywebview from exposing it

    # ---- files -----------------------------------------------------------
    def file_info(self, path):
        p = Path(path).expanduser()
        if not p.is_file():
            return _missing(path)
        try:
            return {
                "path": str(p), "name": p.name, "folder": str(p.parent),
                "size_bytes": p.stat().st_size, "line_count": _count_lines(p),
                "guess": detect_log_type(p),
            }
        except OSError as exc:
            return {"error": f"Sieve couldn't open that file ({exc.strerror or exc})."}

    def pick_file(self):
        if self._window is None:
            return {"error": "no window"}
        import webview
        chosen = self._window.create_file_dialog(webview.OPEN_DIALOG, allow_multiple=False)
        if not chosen:
            return {"cancelled": True}
        return {"path": chosen[0] if isinstance(chosen, (list, tuple)) else chosen}

    def save_file(self, name):
        if self._window is None:
            return {"error": "no window"}
        import webview
        chosen = self._window.create_file_dialog(webview.SAVE_DIALOG, save_filename=name)
        if not chosen:
            return {"cancelled": True}
        return {"path": chosen[0] if isinstance(chosen, (list, tuple)) else chosen}

    def reveal(self, path):
        try:
            if sys.platform == "darwin":
                subprocess.Popen(["open", "-R", path])
            elif sys.platform == "win32":
                subprocess.Popen(["explorer", "/select,", path])
            else:
                subprocess.Popen(["xdg-open", str(Path(path).parent)])
            return {"ok": True}
        except OSError:
            return {"error": "Couldn't open the folder."}

    # ---- analysis --------------------------------------------------------
    def analyze(self, path, log_type):
        if log_type not in TYPES:
            return {"error": "Choose Logins (SSH) or Website visits (Apache)."}
        p = Path(path).expanduser().resolve()
        if not p.is_file():
            return _missing(path)
        try:
            result = analyze_log(p, log_type)
            line_count = _count_lines(p)
            wanted = {e["line_number"] for f in result["findings"] for e in f["evidence"]}
            stamps = line_timestamps(p, log_type, wanted)
        except OSError as exc:
            return {"error": f"Sieve couldn't read that file ({exc.strerror or exc})."}

        all_failed = line_count > 0 and result["skipped_records"] == line_count
        if not all_failed:
            # A failed run (wrong log type) must not replace what the UI is
            # still showing, or reports and exports would mix two files.
            self._last, self._last_path = result, p
            recent_store.add_recent(str(p), log_type, self._recent_store)
        return {
            "result": result,
            "file": {"name": p.name, "folder": str(p.parent),
                     "size_bytes": p.stat().st_size, "line_count": line_count},
            "timeline": build_timeline(result, stamps),
            "top_sources": _top_sources(result),
            "stats": _stats(result),
            "all_failed": all_failed,
        }

    def report_text(self, finding_id):
        if self._last is None:
            return {"error": "Run an analysis first."}
        return {"text": report_text(self._last, finding_id)}

    def read_lines(self, start, end):
        if self._last_path is None:
            return {"error": "Run an analysis first."}
        out = []
        try:
            with self._last_path.open("rb") as fh:
                for n, raw in enumerate(fh, start=1):
                    if n > end:
                        break
                    if n >= start:
                        out.append({"n": n, "text": raw.decode("utf-8", "replace").rstrip("\r\n")})
        except OSError:
            return {"error": "The log file can't be read anymore."}
        return {"lines": out}

    # ---- export ----------------------------------------------------------
    def default_export_name(self, fmt):
        if self._last is None:
            return {"error": "Run an analysis first."}
        return {"name": default_filename(self._last, fmt)}

    def export(self, fmt, finding_id, dest):
        if self._last is None:
            return {"error": "Run an analysis first."}
        try:
            path = export_report(self._last, dest, fmt, finding_id, APP_VERSION)
        except (OSError, ValueError) as exc:
            return {"error": f"Couldn't save the file ({getattr(exc, 'strerror', None) or exc})."}
        return {"path": str(path)}

    def recent(self):
        return recent_store.load_recent(self._recent_store)


# ---- payload helpers -------------------------------------------------------
def _top_sources(result, limit=5):
    lines, worst = {}, {}
    for f in result["findings"]:
        ip = f["source_ip"]
        lines.setdefault(ip, set()).update(e["line_number"] for e in f["evidence"])
        worst[ip] = max(worst.get(ip, 0), SEVERITY_RANK.get(f["severity"], 1))
    ranked = sorted(lines, key=lambda ip: (-len(lines[ip]), ip))[:limit]
    return [{"ip": ip, "lines": len(lines[ip]), "worst": worst[ip]} for ip in ranked]


def _pages(result):
    pages = []
    for f in result["findings"]:
        for e in f["evidence"]:
            try:
                target = parse_apache_line(e["text"], e["line_number"])["request_target"]
            except ValueError:
                continue
            if target:
                page = unquote(target.partition("?")[0])
                if page not in pages:
                    pages.append(page)
    return pages


def _stats(result):
    findings = result["findings"]
    if result["log_type"] == "ssh":
        people, label = [], "Accounts involved"
        for f in findings:
            for u in f["usernames"]:
                if u not in people:
                    people.append(u)
    else:
        people, label = _pages(result), "Pages involved"

    highest = None
    for sev in ("high", "medium", "low"):
        if any(f["severity"] == sev for f in findings):
            highest = sev
            break

    starts = [datetime.fromisoformat(f["first_seen"]) for f in findings]
    ends = [datetime.fromisoformat(f["last_seen"]) for f in findings]
    return {
        "addresses": len({f["source_ip"] for f in findings}),
        "highest": highest,
        "highest_count": sum(f["severity"] == highest for f in findings) if highest else 0,
        "people": people,
        "people_label": label,
        "span_start": min(starts).isoformat() if starts else None,
        "span_end": max(ends).isoformat() if ends else None,
    }
