# M1.2 Manual acceptance plan

**Prerequisites:** Docker Desktop or local PostgreSQL 16+; Go 1.23+; local, disposable database.

1. `docker compose -f docker-compose.db.yml up -d` (if Docker installed).
2. In a trusted development terminal: `export DATABASE_URL='postgres://scanova:scanova_dev_only@127.0.0.1:5432/scanova?sslmode=disable'`.
3. `go mod tidy`, then `go run ./cmd/migrate up`, then `go run ./cmd/migrate version` (expect version=1 dirty=false), and `go run ./cmd/dbcheck` (8/8 tables).
4. `go run ./cmd/api`, then call `/health` (200) and `/ready` (200).
5. Verify all 8 tables exist using the SQL in `schema.md`.
6. Run `go test ./...`, `go build ./...`, `go vet ./...`.
7. OPTIONAL: In a separate **throwaway** database with a name ending `_test`, set `M1_TEST_DATABASE_URL` and run `go test -tags=integration ./internal/database -v`.
8. Stop PostgreSQL and confirm `/ready` responds 503 when API stays running (it should not claim readiness while DB unavailable).
9. Keep M1.1 `/health` independent of DB liveness; do **not** expose application to public networks.

**Acceptance:** Migrations can be applied on a fresh DB; GORM can connect; pool is bounded; checks/uniqueness/foreign keys prevent invalid writes; tests pass; no secrets committed. 

**Rollback:** `MIGRATIONS_ALLOW_DOWN=1 APP_ENV=development go run ./cmd/migrate down 1` is **destructive**; only run against disposable local databases.
