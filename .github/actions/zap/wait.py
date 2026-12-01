"""The ZAP readiness waiter. It runs inside the pinned ZAP image on the internal
network and polls the target's OpenAPI document every 2 seconds until it
answers 200 with a JSON object holding an openapi or swagger key, then exits 0.
The host loop in container.sh owns the timeout and watches the target.

Usage: python3 /wait.py <url>
"""

import json
import sys
import time
import urllib.request


def ready(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            if response.status != 200:
                return False
            document = json.loads(response.read(5_000_000))
    except Exception:  # noqa: BLE001 (any failure means not ready yet)
        return False
    return isinstance(document, dict) and ("openapi" in document or "swagger" in document)


def main():
    url = sys.argv[1]
    while not ready(url):
        time.sleep(2)
    print("ready: " + url)


if __name__ == "__main__":
    main()
