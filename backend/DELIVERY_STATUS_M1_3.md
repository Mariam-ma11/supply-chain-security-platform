# DEPSCOPE – Menna M1.3 Delivery Status

**Owner:** M1 (Menna)
**Task:** Phase 2 / M1.3 Core REST APIs
**Type:** Implemented Go source code + tests + documentation, with local validation required.

## Implemented

- [x] REST handlers for projects, scan request records, scan/task reading, findings, SBOM metadata, stored risk assessments.
- [x] GORM repository against the existing eight M1.2 tables, scoped by the configured local owner UUID.
- [x] Request/URL/UUID/branch/filter/pagination validation and generic error responses.
- [x] Local-only demo user initializer; feature fails closed in production until M1.6 authentication.
- [x] DEPSCOPE name used for new API identity and documentation; legacy `scanova/backend` imports and PostgreSQL database are retained for compatibility.
- [x] Unit tests for validators and handler behavior; optional DB-backed integration test for real SQL and owner isolation.

## Verified in preparation environment

- [x] `gofmt` completed for added/updated Go files.
- [x] Pure-standard-library validator tests passed using `GO111MODULE=off go test ./internal/validation`.

## Must be verified on the Mac before accepting M1.3

- [ ] `go mod tidy`, `go test ./...`, `go build ./...`, `go vet ./...` (Go deps unavailable for full compile in creation environment).
- [ ] PostgreSQL is healthy and the M1.2 schema remains present.
- [ ] `go run ./cmd/devseed` outputs a UUID and is configured as `DEPSCOPE_DEV_USER_ID`.
- [ ] API starts and `/ready` returns HTTP 200.
- [ ] Create/list/update projects and create/read pending scans using real PostgreSQL.
- [ ] Missing risk returns `RISK_NOT_AVAILABLE`, not a fake score.
- [ ] Integration tests pass on **disposable** `scanova_test` DB if test DB is available.
- [ ] PR reviewed; no `.env`, secrets or unrelated teammate files included.

## Out of scope (later tasks)

- M1.4 Scan Orchestrator / background queue / scanner task execution.
- M1.5 Actual scanner integrations and ingestion of findings or SBOM artifacts.
- M1.6 Production authentication, OAuth, public-facing authorization and security hardening.
