#!/usr/bin/env python3
"""DEPSCOPE M1.6 local acceptance demo. Uses only the Python standard library.

Requires an already-running local M1.6 API + trusted workspace.
Does not clone repositories, configure scanners, or print auth tokens.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

BASE = os.getenv("DEPSCOPE_DEMO_URL", "http://127.0.0.1:8083").rstrip("/")
PROJECT = os.getenv("DEPSCOPE_DEMO_PROJECT_ID", "")
TOKEN = os.getenv("DEPSCOPE_DEMO_API_TOKEN", "")
MODE = os.getenv("DEPSCOPE_DEMO_MODE", "real")


def api(method, path, data=None):
    headers = {"Authorization": "Bearer " + TOKEN}
    if data is not None:
        headers["Content-Type"] = "application/json"
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(BASE + path, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, json.load(resp)
    except urllib.error.HTTPError as e:
        print("API error:", e.code, e.read(1024).decode(errors="replace"), file=sys.stderr)
        raise


def main():
    parts = urlsplit(BASE)
    if parts.scheme != "http" or parts.hostname not in {"127.0.0.1", "localhost", "::1"}:
        sys.exit("Demo must target the loopback HTTP API only")
    if not PROJECT or not TOKEN or MODE not in ("mock", "real"):
        sys.exit("Set DEPSCOPE_DEMO_PROJECT_ID and DEPSCOPE_DEMO_API_TOKEN; DEPSCOPE_DEMO_MODE=mock|real")
    status, ready = api("GET", "/ready")
    if status != 200:
        sys.exit("Database unavailable")
    print("Readiness:", ready.get("status"))
    status, created = api("POST", "/api/v1/projects/" + PROJECT + "/scans", {})
    if status != 202:
        sys.exit("Could not create scan")
    scan_id = created["scan"]["id"]
    print("New scan:", scan_id)
    status, queued = api("POST", "/api/v1/scans/" + scan_id + "/execute-" + MODE)
    if status != 202 or queued.get("task_count") != 4:
        sys.exit("Scheduler did not enqueue 4 tasks")
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        _, scan = api("GET", "/api/v1/scans/" + scan_id)
        state = scan["scan"]["status"]
        if state in {"completed", "failed", "partial"}:
            break
        time.sleep(3)
    else:
        sys.exit("Timed out waiting for scan")
    _, tasks = api("GET", "/api/v1/scans/" + scan_id + "/tasks")
    _, findings = api("GET", "/api/v1/scans/" + scan_id + "/findings?limit=1")
    _, sbom = api("GET", "/api/v1/scans/" + scan_id + "/sbom")
    print("Execution mode:", scan["scan"]["execution_mode"])
    print("Scan status:", state)
    for task in tasks["tasks"]:
        print("  -", task["scanner_type"], task["status"], "attempt", task["attempt"])
    print("Findings:", findings.get("total", 0))
    print("SBOM documents:", len(sbom.get("documents", [])))
    print("SBOM components:", len(sbom.get("components", [])))
    if len(tasks["tasks"]) != 4:
        sys.exit("FAIL: expected exactly four scanner tasks")
    if MODE == "real":
        if state != "completed" or len(sbom.get("documents", [])) == 0:
            sys.exit("INCOMPLETE: investigate scanner failure / missing SBOM")
    elif state != "completed":
        sys.exit("INCOMPLETE: mock scheduler did not finish")
    print("PASS: DEPSCOPE local M1.6 acceptance")


if __name__ == "__main__":
    main()
