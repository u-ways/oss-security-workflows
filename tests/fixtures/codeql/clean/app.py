"""Clean fixture for the CodeQL e2e test: the same route without a shell."""

import subprocess

from flask import Flask, abort, request

app = Flask(__name__)

ALLOWED_HOSTS = {"localhost", "127.0.0.1"}


@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    if host not in ALLOWED_HOSTS:
        abort(400)
    result = subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True)
    return result.stdout
