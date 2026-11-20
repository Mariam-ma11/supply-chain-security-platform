#!/usr/bin/env python3
"""Safe local M2.4 acceptance: one real scan, owner-scoped API, persisted report.
No secrets or raw findings are printed.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

base = os.getenv("DEPSCOPE_DEMO_URL", "http://127.0.0.1:8085").rstrip("/")
url = urllib.parse.urlparse(base)
if url.scheme != "http" or url.hostname not in ("127.0.0.1", "localhost") or url.username or url.password:
    sys.exit("ERROR: M2.4 demo only targets a local HTTP server")
project_id = os.environ.get("DEPSCOPE_DEMO_PROJECT_ID", "")
token = os.environ.get("DEPSCOPE_DEMO_API_TOKEN", "")
if not project_id or not token:
    sys.exit("ERROR: set DEPSCOPE_DEMO_PROJECT_ID and DEPSCOPE_DEMO_API_TOKEN locally")


def request(method, route, data=None):
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(
        base + "/api/v1" + route,
        data=body,
        method=method,
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as res:
            return res.status, json.load(res)
    except urllib.error.HTTPError as exc:
        sys.exit(f"ERROR: API returned HTTP {exc.code} at {route}")


_, created = request("POST", f"/projects/{project_id}/scans", {})
scan_id = created["scan"]["id"]
status, queued = request("POST", f"/scans/{scan_id}/execute-real")
if status != 202 or queued.get("execution_state") != "queued_real":
    sys.exit("ERROR: real scan not queued")
print("M2.4 new scan:", scan_id, flush=True)
deadline = time.monotonic() + 360
while time.monotonic() < deadline:
    _, state = request("GET", f"/scans/{scan_id}")
    if state["scan"]["status"] in ("completed", "partial", "failed"):
        break
    time.sleep(3)
else:
    sys.exit("ERROR: scan timed out while waiting for task completion")
_, tasks = request("GET", f"/scans/{scan_id}/tasks")
for task in tasks["tasks"]:
    print("Task:", task["scanner_type"], task["status"], flush=True)
dep = next((x for x in tasks["tasks"] if x["scanner_type"] == "dependency"), None)
if dep is None or dep["status"] != "completed":
    sys.exit("ERROR: dependency task did not finish successfully")
_, response = request("GET", f"/scans/{scan_id}/dependency-analysis")
analysis = response["analysis"]
if analysis.get("schema_version") != "m2.3-v1":
    sys.exit("ERROR: missing persisted M2.3 report")
_, findings = request("GET", f"/scans/{scan_id}/findings?scanner_type=dependency&limit=1")
summary = analysis.get("summary", {})
print("Processed:", summary.get("processed_findings"))
print("Raw findings:", summary.get("source_findings"))
print("Metadata fetched:", summary.get("metadata_fetched"))
print("Reported fixes:", summary.get("with_reported_fix"))
print("Persisted dependency findings:", findings.get("total"))
if findings.get("total") != summary.get("processed_findings"):
    sys.exit("ERROR: PostgreSQL findings do not match processed report")
print("PASS: DEPSCOPE M2.4 integration + PostgreSQL + secured API", flush=True)
