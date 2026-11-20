# SCANOVA – M1.2 PostgreSQL Database Implementation

**Owner:** Menna (M1) · **Phase 2 / Task 2 of 6** · Go + Gin + GORM + PostgreSQL + golang-migrate

This is the **M1.1 foundation plus M1.2 database layer**. It does not yet implement CRUD HTTP APIs, scan execution, scanner adapters, or auth. The existing `/health` and `/api/v1/ping` endpoints are preserved. `/ready` reflects live DB readiness.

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
