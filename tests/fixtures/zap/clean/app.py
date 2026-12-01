"""Clean fixture for the ZAP e2e test: the same API, with JSON replies and no shell.

Like the companion fastapi-app-template, it listens on 0.0.0.0:8080 and exits
with code 3 at start-up unless AUTH_ENABLED=false, so the e2e calls prove that
zap-container-env reaches the container. It uses the standard library only.
"""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

if os.environ.get("AUTH_ENABLED", "true").lower() != "false":
    sys.stderr.write("AUTH_ENABLED is not false and no identity provider is configured; exiting.\n")
    sys.exit(3)

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "openapi.json"), "rb") as document:
    OPENAPI = document.read()


class Handler(BaseHTTPRequestHandler):
    server_version = "fixture"
    sys_version = ""

    def do_GET(self):  # noqa: N802 (the name http.server calls)
        url = urlsplit(self.path)
        if url.path == "/openapi.json":
            self.reply(200, OPENAPI)
        elif url.path == "/echo":
            msg = parse_qs(url.query).get("msg", [""])[0]
            self.reply(200, json.dumps({"msg": msg}).encode())
        else:
            self.reply(404, b'{"detail": "Not Found"}')

    def reply(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
