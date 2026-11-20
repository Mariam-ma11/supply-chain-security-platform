# DEPSCOPE — M1.5 Real Scanner Integration & Results Storage

**Owner:** M1 — Menna  
**Language:** Go 1.23+, Gin, GORM, PostgreSQL 16  
**Status:** Implementation ready for verification; not production approved

## Purpose

M1.4's Mock Orchestrator remains available. M1.5 adds a separately gated
`execute-real` execution mode for four installed external scanner binaries,
with normalized results persisted before a task can be marked complete.

| Scanner / team | CLI | Input | Persisted output |
|---|---|---|---|
| M2 Dependency | OSV-Scanner | Approved local project checkout | `findings` / vulnerability IDs |
| M3 SBOM | Syft | Same checkout | `components`, `sbom_documents`, private CycloneDX JSON |
| M4 Secret | Gitleaks | Same checkout | **Redacted** secret findings only |
| M5 Container | Trivy image | Explicitly configured image reference | Container vulnerabilities and misconfig findings |

**No GitHub clone is triggered by the HTTP API.** The project's `repository_url`
remains metadata, and the M1.5 real scan always uses the server operator's
`DEPSCOPE_SCAN_WORKSPACE`. Image scanning requires `DEPSCOPE_CONTAINER_IMAGE`.
If absent, the container task fails and the parent scan becomes `partial` when
other scanners succeed; this is not misreported as clean.

## Data flow

1. `POST /api/v1/projects/{id}/scans` creates a fresh pending scan (M1.3).
2. `POST /api/v1/scans/{scan_id}/execute-real` is registered ONLY in local
   dev/test mode, with `DEPSCOPE_REAL_SCAN_ENABLED=true` and a configured dev user.
3. The M1.4 worker pool creates and claims exactly four `scan_tasks`.
4. Each Go adapter executes a fixed, allowlisted CLI command with a timeout.
   Commands are built using `exec.CommandContext`, not a shell. The local
   workspace is pre-staged by the operator; the API does not accept a path.
5. The adapter parses tool JSON into the `scannercontract.Result` shape.
6. PostgreSQL transaction: store validated findings, components, SBOM metadata,
   update the `scan_tasks` row and aggregate the `scans` status atomically.
7. `GET .../findings`, `GET .../sbom`, `GET .../tasks` return actual stored data.
   Risk scoring is still M6; M1.5 does not invent a score.

## Separation and limitation

`execution_mode=mock` never stores fake findings. `execution_mode=real` only
marks completed when a CLI ran, its JSON was validated and the result-saving
transaction succeeded. A missing binary, timeout, unreadable output, or missing
container image causes an individual task to fail. Expected `partial` outcomes
are explicitly supported.

**Local verification only — not safe to deploy to public production yet.**
Current dev APIs use a local fixed user instead of authentication (M1.6).
External tools are OS processes, not sandboxed containers here: they must ONLY
scan trusted, owner-approved local workspaces. Before accepting untrusted third-
party repositories, M7/M1 must provide separate, ephemeral, low-privilege worker
containers with CPU/memory/network limits, storage isolation and hardened
execution; add authenticated access and stronger cross-process scheduling.
OSV call analysis is disabled because some toolchains can execute project builds.

## Secret handling

Gitleaks writes its raw report to a private temporary directory under `/tmp`.
The report is deleted before returning. The parser intentionally never maps
`Secret`, `Match`, `Line` or author/commit messages into a public finding.
Only rule ID, file location, severity, fingerprint (hashed), and a literal
`[REDACTED]` placeholder reach PostgreSQL. Scanner stderr is discarded rather
than logged, and subprocesses receive an allowlisted subset of environment
variables (not the backend's `DATABASE_URL`).

## Artifact handling

The Syft CycloneDX JSON is saved as `DEPSCOPE_ARTIFACT_DIR/{scan_uuid}/bom.cdx.json`
with file mode `0600`; its relative path, version and SHA-256 are saved in
`sbom_documents`. The artifact directory must be outside the scanned workspace.
The public API returns artifact metadata only; authenticated SBOM download
must be added in a later security pass (M1.6).

## Local test checklist

```bash
cd backend
go mod tidy
go test ./...
go build ./...
go vet ./...
```

To test real scanners, first verify all installed tools individually:

```bash
command -v osv-scanner
command -v syft
command -v gitleaks
command -v trivy
```

Configure a trusted checkout and private output root, *not the source of an
arbitrary remote URL*:

```bash
export APP_ENV=development
export DATABASE_URL='postgres://scanova:scanova_dev_only@127.0.0.1:5432/scanova?sslmode=disable'
export DEPSCOPE_DEV_USER_ID="$(go run ./cmd/devseed)"
export DEPSCOPE_REAL_SCAN_ENABLED=true
export DEPSCOPE_SCAN_WORKSPACE="$HOME/Downloads/supply-chain-security-platform"
export DEPSCOPE_ARTIFACT_DIR="$HOME/Downloads/depscope-private-artifacts"
export REAL_TASK_TIMEOUT=180s
export HTTP_PORT=8082
# Optional only if you have a known, approved image:
# export DEPSCOPE_CONTAINER_IMAGE='depscope:test'
go run ./cmd/api
```

In another terminal, create a **new** scan using the known project UUID from
M1.3, then take `scan.id` from its response:

```bash
PROJECT_ID='2fbb9555-769d-4ebf-991f-896e3d9b81c9' # existing local example
curl -s -X POST "http://127.0.0.1:8082/api/v1/projects/$PROJECT_ID/scans" \
  -H 'Content-Type: application/json' -d '{}'
SCAN_ID='<the-new-uuid-from-the-previous-response>'
curl -i -X POST "http://127.0.0.1:8082/api/v1/scans/$SCAN_ID/execute-real"
curl -s "http://127.0.0.1:8082/api/v1/scans/$SCAN_ID/tasks" | python3 -m json.tool
curl -s "http://127.0.0.1:8082/api/v1/scans/$SCAN_ID/findings" | python3 -m json.tool
curl -s "http://127.0.0.1:8082/api/v1/scans/$SCAN_ID/sbom" | python3 -m json.tool
```

**Important:** Project ID may differ on a fresh database; read from GET
`/api/v1/projects` rather than assuming the example ID exists.

### Optional isolated DB integration tests

Use only a DISPOSABLE database named `scanova_test` and its own DB credentials.
Integration tests run schema migrations and write temporary records.

```bash
export M1_TEST_DATABASE_URL='postgres://scanova:your_test_password@127.0.0.1:5432/scanova_test?sslmode=disable'
go test -tags integration ./internal/orchestrator ./internal/router
```

**Do not point `M1_TEST_DATABASE_URL` at your normal `scanova` database.**

## Acceptance criteria

- `go test`, `go build`, `go vet` all pass on Menna's machine.
- A fresh scan creates exactly four task records; each has one attempt.
- A known vulnerable dependency produces a real stored dependency finding.
- Syft components and a CycloneDX artifact appear in storage.
- A fake secret is detected without its value in the API or database.
- Trivy produces container findings when an approved image is configured.
- Failed tools produce `failed` tasks / `partial` scans, not a "clean" result.
- Replaying the same real scan returns `409`, no duplicate findings.
- No raw scanner stdout/stderr, credentials, or secret report files are committed.
