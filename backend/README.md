# DEPSCOPE – Go Backend (M1.1 + M1.2 + M1.3)

**Owner:** Menna (M1) · **Phase 2 / Task 2 of 6** · Go + Gin + GORM + PostgreSQL + golang-migrate

This package contains **M1.1 foundation, M1.2 database, and M1.3 Core REST APIs**. M1.3 adds real PostgreSQL-backed project/scan CRUD and read-only findings/SBOM/risk endpoints. Scanner execution, real authentication, and a deployed public API are **not implemented**. The existing `/health` and `/api/v1/ping` endpoints are preserved. `/ready` reflects live DB readiness.

## Prerequisites
- Go **1.23+** and network access for first `go mod tidy`.
- PostgreSQL **16+** locally or via Docker Desktop.
- A terminal located at `backend/` (not the repository root).

## Quick start (macOS / Linux)

```bash
# 1. From backend/
# Only if Docker Desktop is installed; otherwise use your local PostgreSQL.
docker compose -f docker-compose.db.yml up -d

# 2. For local development only: do not commit your real .env or credentials.
export APP_ENV=development
export DATABASE_URL='postgres://scanova:scanova_dev_only@127.0.0.1:5432/scanova?sslmode=disable'
export ALLOWED_ORIGINS='http://localhost:5173'

# 3. Fetch dependencies and apply versioned SQL schema.
go mod tidy
go run ./cmd/migrate up
go run ./cmd/migrate version
go run ./cmd/dbcheck      # read-only validation: 8/8 tables

# 4. Launch API with a verified DB connection.
go run ./cmd/api
```

In a **second terminal**, test:

```bash
curl -i http://127.0.0.1:8080/health
curl -i http://127.0.0.1:8080/ready
curl -i http://127.0.0.1:8080/api/v1/ping
```

`/health` = 200 for process liveness, `/ready` = 200 only when PostgreSQL responds, otherwise 503. With DATABASE_URL unset in development, M1.1-only mode still works, but `/ready` is 503. In production the DSN is required. `.env.example` is a reference only; Go **does not automatically load `.env`**. Use environment variables or load a trusted local `.env` explicitly.

## Verifying the eight tables

With Docker:

```bash
docker compose -f docker-compose.db.yml exec postgres psql -U scanova -d scanova -c "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename;"
```

`schema_migrations` is a ninth metadata table created by golang-migrate; the **eight product tables** are `users`, `projects`, `scans`, `scan_tasks`, `components`, `findings`, `sbom_documents`, `risk_assessments`.

## Tests

```bash
go test ./...
go build ./...
go vet ./...
```

Integration tests (optional and **potentially destructive**, only on a disposable separate DB ending `_test`):

```bash
export M1_TEST_DATABASE_URL='postgres://scanova:scanova_dev_only@127.0.0.1:5432/scanova_test?sslmode=disable'
# Create scanova_test with psql before running; ensure it is a disposable test DB.
go test -tags=integration ./internal/database -v
```

See `docs/database/schema.md` and `docs/database/test-plan.md` for schema mapping, database constraints, and handoff.

## Migrations: never run down against real data

- Apply pending versions: `go run ./cmd/migrate up`
- Show version: `go run ./cmd/migrate version`
- Dev-only rollback of exactly one step: `MIGRATIONS_ALLOW_DOWN=1 APP_ENV=development go run ./cmd/migrate down 1`

The rollback deletes all eight SCANOVA tables and all their data. Production rollbacks are disabled here; plan a safe forward migration instead. The backend will **not** call AutoMigrate automatically.

## Folder map
- `migrations/` : authoritative SQL version 1 up/down
- `internal/models/` : GORM model mappings for eight tables
- `internal/database/` : PostgreSQL connection, pool, health
- `cmd/migrate/` : migration CLI (no separate install)
- `cmd/dbcheck/` : read-only smoke check for all 8 product tables
- `docker-compose.db.yml` : local PostgreSQL 16 only; M7 still owns deployment
- `docs/database/` : schema mapping, manual acceptance
- Unchanged M1.1: `pkg/scannercontract`, `/health`, `/api/v1/ping`

## Definition of Done
- [ ] `go mod tidy` succeeded on connected machine, `go.sum` committed
- [ ] Migration `up` applies without SQL errors, version 1 not dirty
- [ ] Eight product tables exist with FK, checks and indexes
- [ ] `go build ./...`, `go test ./...`, `go vet ./...` pass
- [ ] API boots with PostgreSQL connected, `/ready` returns 200
- [ ] `/ready` returns 503 if PostgreSQL unavailable
- [ ] No secrets, passwords, `.env`, or local database volumes in Git
- [ ] Open PR `feature/m1-database`, request review before merge

## Scope and security
M1.2 includes only connection, schema and migrations. Not production-ready. Never deploy the API publicly without M1.6 auth/security, and never run down on real data. Raw secrets must never be persisted. No application scanner code has been added here.


## M1.3 – Local Core REST API demo (DEPSCOPE)

**Important:** All M1.3 CRUD routes are **disabled in production** until M1.6 authentication is implemented.
In development, enabling `DEPSCOPE_DEV_USER_ID` binds the service to `127.0.0.1` to keep the demonstration local. Never use this temporary identity in a shared or public deployment. Existing `scanova/backend` module name and legacy database credentials were intentionally **not renamed** to preserve compatibility with the M1.1/M1.2 GitHub history and running PostgreSQL volume. The product's public name is **DEPSCOPE**.

```bash
cd backend
# Keep the same Docker/database from M1.2, do not delete its volume.
docker compose -f docker-compose.db.yml up -d
export APP_ENV=development
export DATABASE_URL='postgres://scanova:scanova_dev_only@127.0.0.1:5432/scanova?sslmode=disable'
go run ./cmd/migrate up
export DEPSCOPE_DEV_USER_ID="$(go run ./cmd/devseed)"
echo "Local dev user: $DEPSCOPE_DEV_USER_ID"
go run ./cmd/api
```

In a second terminal:

```bash
curl -i http://127.0.0.1:8080/ready
curl -sS -X POST http://127.0.0.1:8080/api/v1/projects \
  -H 'Content-Type: application/json' \
  -d '{"name":"DEPSCOPE Self Scan","repository_url":"https://github.com/Mariam-ma11/supply-chain-security-platform","default_branch":"main"}'
curl -sS http://127.0.0.1:8080/api/v1/projects
```

Copy the actual `project.id` from the create response and replace `<PROJECT_UUID>`:

```bash
curl -sS -X POST http://127.0.0.1:8080/api/v1/projects/<PROJECT_UUID>/scans \
  -H 'Content-Type: application/json' -d '{}'
```

M1.3 creates a real `pending` scan record but returns `execution_state: not_scheduled`; no scan workers run.
For complete routes, request/response formats, pagination, errors and testing, see `docs/api/core-rest-api.md`.

### M1.3 acceptance

```bash
go test ./...
go build ./...
go vet ./...
```

Optionally run database-backed integration tests on a **disposable** `scanova_test` database only:

```bash
M1_TEST_DATABASE_URL='postgres://scanova:scanova_dev_only@127.0.0.1:5432/scanova_test?sslmode=disable' go test -tags=integration ./internal/router -v
```

Requires the separate `scanova_test` DB to exist. Never run migrations or integration tests on a production database.

## Phase 2 / M1.4 — Mock Scan Orchestrator (DEPSCOPE)

`M1.4` adds a durable PostgreSQL scan-task lifecycle and a bounded Go worker pool.
It intentionally does **not** scan repositories, execute OSV/Syft/Gitleaks/Trivy,
write vulnerabilities, or compute Risk Scores. `execution_mode: "mock"` identifies
all simulated runs to prevent confusing mock completion with a real security scan.

In development mode only, with `DATABASE_URL` and `DEPSCOPE_DEV_USER_ID` set:

```bash
# On the M1.4 branch, from backend/:
go mod tidy
go run ./cmd/migrate up   # applies 000002_scan_execution_mode
# Ensure PostgreSQL is running, then:
go run ./cmd/api
```

In a separate terminal, use the **UUID of a pending scan**:

```bash
curl -i -X POST 'http://127.0.0.1:8080/api/v1/scans/SCAN_UUID/execute-mock'
curl -s 'http://127.0.0.1:8080/api/v1/scans/SCAN_UUID/tasks'
curl -s 'http://127.0.0.1:8080/api/v1/scans/SCAN_UUID'
```

The first request returns 202, `queued_mock`, and `task_count: 4`. Task states
progress from `pending` to `running` to `completed` (or `failed` / `partial`),
while PostgreSQL persists status, attempts, timestamps and sanitized error codes.
A repeat submission after execution starts returns 409. Worker concurrency is
controlled by `ORCH_WORKERS` (default 4) and per-task mock timeout by
`MOCK_TASK_TIMEOUT` (default `4s`). On restart, previously running mock tasks
are marked `INTERRUPTED`; queued pending mock tasks are resumed.

**Security:** Dev-user APIs bind to localhost only. Mock scanners perform no
repository cloning, shell execution, network access, or real scanning. Authentication,
production workers, real scanner adapters, and findings persistence are outside
M1.4's scope. Do **not** expose this dev server on the internet.

Tests: `go test ./... && go build ./... && go vet ./...`. Optional PostgreSQL
integration tests require a *disposable* `scanova_test` database:
`M1_TEST_DATABASE_URL=... go test -tags=integration ./...`.

## M1.5 — Real Scanner Integration (LOCAL DEVELOPMENT ONLY)

The experimental real-execution path is **disabled by default**. It accepts
no arbitrary repository URL/path at runtime; it scans only a fixed, trusted
local checkout configured by the operator. Four Go CLI adapters wrap
OSV-Scanner, Syft, Gitleaks and Trivy. Validated real results are written to
PostgreSQL and private CycloneDX artifacts are stored outside the source tree.

Set `DEPSCOPE_REAL_SCAN_ENABLED=true` together with `DEPSCOPE_SCAN_WORKSPACE`,
`DEPSCOPE_ARTIFACT_DIR` and a development user ID to enable the
`POST /api/v1/scans/{id}/execute-real` endpoint. A `DEPSCOPE_CONTAINER_IMAGE`
is required for Trivy image findings. A failed/missing scanner marks its task
failed; it does not simulate a successful scan. The old mock endpoint remains
available and does not generate security findings.

**Detailed setup, security limitations, tool versions and acceptance tests:**
[`docs/scanner-integration/m1-5-design.md`](docs/scanner-integration/m1-5-design.md).

## M1.6 security acceptance

See `docs/security/m1-6-security-and-demo.md` for local bearer authentication, security checks, CI, and final demo.
