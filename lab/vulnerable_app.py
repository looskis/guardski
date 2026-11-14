#!/usr/bin/env python3
"""A deliberately vulnerable local app for authorized Guardski demos.

Run only on an isolated host you own. It has no authentication, no rate limiting, and
intentionally reflects input and leaks SQL error text. Bind it to loopback by default.

    python lab/vulnerable_app.py --port 8099
"""

from __future__ import annotations

import argparse
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

INDEX = b"""<html><body>
<h1>Guardski lab</h1>
<ul>
<li><a href="/search?q=1">/search?q=1</a></li>
<li><a href="/redirect?next=/search">/redirect?next=/search</a></li>
<li><a href="/reflect?q=hello">/reflect?q=hello</a></li>
</ul>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server API
        parsed = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        if parsed.path == "/search":
            value = (query.get("q") or [""])[0]
            if "AND '1'='1" in value:
                self._send(200, b"result: one item")
            elif "AND '1'='2" in value:
                self._send(200, b"no results")
            elif "'" in value or '"' in value:
                self._send(500, b"You have an error in your SQL syntax near ...")
            else:
                self._send(200, b"result: one item")
        elif parsed.path == "/redirect":
            target = (query.get("next") or [""])[0]
            self.send_response(302)
            self.send_header("Location", target)
            self.end_headers()
        elif parsed.path == "/reflect":
            value = (query.get("q") or [""])[0].encode()
            self._send(200, b"<html><body>" + value + b"</body></html>")
        else:
            self._send(200, INDEX)

    def _send(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8099)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Guardski lab on http://{args.host}:{args.port} (authorized use only)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
