# DEPSCOPE — M1.5 Delivery Status

**Member:** M1 — Menna

**Task:** Scanner Integration & Results Storage

## Implemented

- Four Go CLI adapters: OSV-Scanner, Syft, Gitleaks and Trivy.
- Separate local-only `POST /api/v1/scans/:scan_id/execute-real` execution mode.
- Config-locked workspace and container-image reference (no untrusted URL execution).
- Reuse existing four-worker orchestration and timeout/recovery logic.
- Atomically persist findings, components, SBOM metadata and task completion.
- Redacted secret findings and a private temporary Gitleaks report.
- Private CycloneDX JSON artifacts and SHA-256 metadata.
- Unit tests with fake CLI fixtures and optional PostgreSQL integration test.
- Documentation and local end-to-end test procedure.

## Verified in the author's execution environment

- `go test ./internal/scanners ./pkg/scannercontract` passed.
- Go source files were formatted and syntax-checked.

## Not verified here

- Full Go project build (Go dependencies not downloadable in this environment).
- Live PostgreSQL persistence (test database not available here).
- Real OSV, Syft, Gitleaks or Trivy binary execution (tools not installed here).
- Safe execution on untrusted repositories: **NOT SUPPORTED** by this local MVP.

Run the documented acceptance tests on the user's Mac before calling M1.5
completed or merging its PR. External scanner modules can later be substituted
with M2-M5 implementations of the same scanner contract.
