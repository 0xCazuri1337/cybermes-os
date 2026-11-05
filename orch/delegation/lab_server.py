"""Deliberately vulnerable lab app for Phase 4 delegation exercises.

Local loopback only (127.0.0.1). Behaviour per endpoint mirrors what
orch.hunt_exec signal detectors look for, so hunts file REAL findings
with stored evidence:

  /search?q=...     reflects q literally (XSS reflection when q
                    contains a <script> sink); a quote in q returns a
                    body containing a SQL error signature (SQLi leak).
  any path          always sends CORS wildcard + credentials headers
                    (origin reflection signal).

Run:  python orch/delegation/lab_server.py [port]   (default 8911)
"""
from __future__ import annotations

import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # keep exercise logs readable
        pass

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        first = {k: v[0] for k, v in q.items()}
        body_parts = ["<html><body><h1>Lab search</h1>"]
        for k, v in first.items():
            body_parts.append(f"<p>Results for {v}</p>")
        if any("'" in v or '"' in v for v in first.values()):
            body_parts.append(
                "<pre>You have an error in your SQL syntax; check the "
                "manual that corresponds to your MySQL server version "
                "for the right syntax to use</pre>")
        body_parts.append("</body></html>")
        body = "".join(body_parts).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Server", "LabApp/1.0")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main(port: int = 8911):
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"lab app listening on 127.0.0.1:{port}")
    srv.serve_forever()


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 8911)
