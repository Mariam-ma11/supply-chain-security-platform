# DEPSCOPE M2.2 — Dependency Scanner Engine

**Owner:** M2 (Logina). **Language:** Go. **Status:** source and offline unit tests implemented; live OSV scan must be verified on the team's Mac.

## Purpose

M2.1 discovers dependencies declared by supported local manifests. M1.5 already provides a working OSV-Scanner adapter. **M2.2 connects those existing parts** without cloning repositories, duplicating the CLI adapter, changing the API, or making database migrations.

Pipeline: `trusted local git checkout -> M2.1 inventory -> M1.5 OSV-Scanner adapter -> exact name/version matching -> JSON report`.

## Deliverables

- `internal/dependencyscan/engine.go`: dependency scan coordinator, inventory matcher, deterministic JSON-ready report.
- `cmd/dependency-scan/main.go`: operator-run local CLI with timeout limit and machine-readable JSON.
- `internal/dependencyscan/engine_test.go`: offline tests of matching, version normalization, ambiguity, failures, cancellation, and partial status.
- No change to existing M1.5 APIs, orchestrator, DB schema, or M2.1 source files.

## Quick start on macOS

Prerequisites: Go installed, OSV-Scanner installed (`command -v osv-scanner`), trusted local checkout with `.git`, supported `go.mod` or npm lockfile.

```bash
cd ~/Downloads/supply-chain-security-platform/backend
go test ./internal/dependencyscan ./internal/dependencyinventory ./internal/scanners
command -v osv-scanner
mkdir -p "$HOME/Downloads/depscope-m2-private"
chmod 700 "$HOME/Downloads/depscope-m2-private"
go run ./cmd/dependency-scan \
  --workspace "$HOME/Downloads/supply-chain-security-platform" \
  --timeout 300s \
  > "$HOME/Downloads/depscope-m2-private/m2-2-scan.json"
python3 - <<'PY'
import json, os
p=os.path.expanduser('~/Downloads/depscope-m2-private/m2-2-scan.json')
r=json.load(open(p))
print('Scanner:',r['scanner_status'])
print('Summary:',r['summary'])
print('Example findings:',r['findings'][:3])
PY
```

A nonzero OSV CLI exit status due solely to detected vulnerabilities is handled by the existing M1.5 adapter when valid JSON is returned. If the scan itself fails, the CLI exits nonzero and does **not** claim the project is clean. The command returns exit code 3 for partial results after producing JSON (when built as a binary; `go run` may wrap this exit code).

## Schema

```json
{
  "schema_version": "m2.2-v1",
  "scanner": "osv-scanner",
  "scanner_status": "completed",
  "summary": {
    "total_dependencies": 41,
    "direct_dependencies": 4,
    "transitive_dependencies": 37,
    "unknown_dependencies": 0,
    "total_findings": 0,
    "matched_findings": 0,
    "unmatched_findings": 0,
    "ambiguous_findings": 0
  },
  "inventory": {"schema_version": "m2.1-v1", "summary": {}, "manifests": [], "dependencies": [], "warnings": []},
  "findings": [],
  "warnings": []
}
```

The figures `41/4/37` are from a prior local M2.1 run, **not guaranteed for subsequent runs**. Example `total_findings: 0` is placeholder JSON, not a claim of zero vulnerabilities.

`matched`: exact name and version found once. `unmatched`: missing or incompatible exact inventory entry; finding preserved. `ambiguous`: same module/version appears in multiple manifests; finding preserved, relationship not guessed. The relationship field reflects M2.1 manifest metadata, **not** proven import paths. Go `v0.38.0` in go.mod matches OSV's `0.38.0`; npm versions are compared exactly.

## Scope and limitations

- OSV checks require tool setup and may contact external vulnerability sources; obtain permission before scanning sensitive code.
- M2.2 runs against an explicitly trusted, pre-staged checkout, **not arbitrary user-submitted repositories**; the shared CLI adapter is not a process sandbox.
- OSV findings are advisory matches, not proof that vulnerable functions are reachable.
- M2.3 adds richer CVE/GHSA severity, fixed version normalization and deduplication; do not fabricate missing severity or fixes here.
- M2.4 will integrate this enriched report into backend workflows / persistence; **this standalone M2.2 tool does not itself store results in PostgreSQL**. M1.5 separately stores raw adapter findings.
- Keep generated reports outside the repo; they can include package and vulnerability metadata. No raw tokens are serialized by this M2.2 report, but still review before sharing.
