"""Development only: serve the UI in a normal browser, backed by the real Api.

    python -m app.devserver [port]

The UI calls POST /api/<method> with a JSON array of arguments. Native
dialogs don't exist in a browser, so pick_file returns a sample log
(app.js calls set_sample when the page URL has ?sample=<path>)
and save_file writes into dist/.
"""

import json
import socketserver
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .api import Api

ROOT = Path(__file__).resolve().parent.parent
UI = Path(__file__).resolve().parent / "ui"


class DevApi(Api):
    sample = str(ROOT / "samples" / "auth-sample.txt")

    def pick_file(self):
        return {"path": self.sample}

    def save_file(self, name):
        out = ROOT / "dist"
        out.mkdir(exist_ok=True)
        return {"path": str(out / f"dev-export{Path(name).suffix}")}

    def set_sample(self, path):
        self.sample = str((ROOT / path).resolve()) if not Path(path).is_absolute() else path
        return {"path": self.sample}


API = DevApi()


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(UI), **kwargs)

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def do_GET(self):
        if self.path.split("?")[0] in ("/", "/index.html"):
            html = (UI / "index.html").read_text(encoding="utf-8")
            data = html.replace("<head>", "<head><script>window.SIEVE_DEV = true</script>", 1).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        super().do_GET()

    def do_POST(self):
        if not self.path.startswith("/api/"):
            self.send_error(404)
            return
        name = self.path[len("/api/"):]
        length = int(self.headers.get("Content-Length") or 0)
        args = json.loads(self.rfile.read(length) or b"[]")
        method = getattr(API, name, None)
        if name.startswith("_") or not callable(method):
            body = {"error": f"Unknown method {name}"}
        else:
            body = method(*args)
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    def server_bind(self):
        # HTTPServer.server_bind does a reverse DNS lookup (getfqdn) that can
        # hang for a long time on some networks. Skip it.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    print(f"Sieve dev server on http://localhost:{port}")
    Server(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
