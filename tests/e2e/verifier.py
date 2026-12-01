#!/usr/bin/env python3
"""A local verification endpoint for the TruffleHog fixture detector.

It listens on 127.0.0.1:8765 only. POST /verify answers 200, so TruffleHog
reports a match as verified; POST /reject answers 403, so it reports the match
as unverified. It reads the request body and never prints or stores it.

Usage: python3 tests/e2e/verifier.py [port]
"""

import http.server
import sys


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802 (the name http.server calls)
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        status = {"/verify": 200, "/reject": 403}.get(self.path, 404)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, format, *args):  # noqa: A002 (the signature http.server uses)
        sys.stderr.write("verifier: %s %s\n" % (self.command, self.path))


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
