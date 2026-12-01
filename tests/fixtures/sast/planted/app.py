"""Planted SAST fixture: insecure on purpose. Never run this code."""

import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    cmd = f"ping -c 1 {host}"
    result = subprocess.run(cmd, shell=True, capture_output=True)
    return result.stdout


@app.route("/trace")
def trace():
    host = request.args.get("host", "")
    subprocess.run(f"traceroute {host}", shell=True)  # nosemgrep: python-subprocess-shell-true
    print("traced", host)
    return "ok"
