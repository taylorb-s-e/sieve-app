"""The last few files the user analyzed, stored in the user's config folder."""

import json
import os
import sys
from datetime import datetime
from pathlib import Path

MAX_ITEMS = 5


def default_store():
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA", Path.home()))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "Sieve" / "recent.json"


def load_recent(store=None):
    store = Path(store or default_store())
    try:
        items = json.loads(store.read_text(encoding="utf-8"))
        return items if isinstance(items, list) else []
    except (OSError, ValueError):
        return []


def add_recent(path, log_type, store=None):
    store = Path(store or default_store())
    entry = {
        "path": str(path),
        "name": Path(path).name,
        "log_type": log_type,
        "analyzed_at": datetime.now().isoformat(timespec="seconds"),
    }
    items = [entry] + [i for i in load_recent(store) if i.get("path") != str(path)]
    items = items[:MAX_ITEMS]
    try:
        store.parent.mkdir(parents=True, exist_ok=True)
        store.write_text(json.dumps(items, indent=2), encoding="utf-8")
    except OSError:
        pass  # Recent files are a convenience; never block an analysis.
    return items
