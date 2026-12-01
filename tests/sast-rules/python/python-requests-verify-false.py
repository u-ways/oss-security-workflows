import httpx
import requests


def fetch(url):
    # ruleid: python-requests-verify-false
    requests.get(url, verify=False)
    # ruleid: python-requests-verify-false
    httpx.post(url, json={}, verify=False)
    # ok: python-requests-verify-false
    requests.get(url, timeout=10)
