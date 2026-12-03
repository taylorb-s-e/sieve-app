"""Sieve desktop entry point: one pywebview window around app/ui."""

import sys
from pathlib import Path

import webview

from .api import Api

BG = "#1c1c1e"


def ui_dir():
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base / "app" / "ui"


def _dark_mac():
    try:
        from AppKit import NSApplication, NSAppearance
        NSApplication.sharedApplication().setAppearance_(
            NSAppearance.appearanceNamed_("NSAppearanceNameDarkAqua"))
    except Exception:
        pass


def _dark_windows(window):
    try:
        import ctypes
        hwnd = window.native.Handle.ToInt32()
        on = ctypes.c_int(1)
        dwm = ctypes.windll.dwmapi
        if dwm.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(on), ctypes.sizeof(on)) != 0:
            dwm.DwmSetWindowAttribute(hwnd, 19, ctypes.byref(on), ctypes.sizeof(on))
    except Exception:
        pass


def _on_drop(window, event):
    files = (event.get("dataTransfer") or {}).get("files") or []
    if files and files[0].get("pywebviewFullPath"):
        import json
        window.evaluate_js(f"window.sieveDrop({json.dumps(files[0]['pywebviewFullPath'])})")


MIN_SIZE = (960, 600)


def _start_size():
    """1280x820, shrunk to fit small screens (e.g. 1366x768 laptops)."""
    w, h = 1280, 820
    try:
        screen = webview.screens[0]
        w = min(w, max(MIN_SIZE[0], screen.width - 40))
        h = min(h, max(MIN_SIZE[1], screen.height - 90))
    except Exception:
        pass
    return w, h


def main():
    api = Api()
    width, height = _start_size()
    window = webview.create_window(
        "Sieve", url=str(ui_dir() / "index.html"), js_api=api,
        width=width, height=height, min_size=MIN_SIZE, background_color=BG,
    )
    api._window = window

    def loaded():
        try:
            from webview.dom import DOMEventHandler
            window.dom.document.events.drop += DOMEventHandler(
                lambda e: _on_drop(window, e), prevent_default=True)
        except Exception:
            pass

    window.events.loaded += loaded
    if sys.platform == "darwin":
        _dark_mac()
    elif sys.platform == "win32":
        window.events.shown += lambda: _dark_windows(window)
    webview.start(debug="--debug" in sys.argv)


if __name__ == "__main__":
    main()
