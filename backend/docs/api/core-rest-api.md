# DEPSCOPE | M1.3 Core REST API Contract

**Member:** M1 — Menna
**Language:** Go / Gin / GORM / PostgreSQL 16
**Status:** Implementation delivered for local verification; production authentication in M1.6.

## Local security boundary

- M1.3 endpoints **only register** when `APP_ENV=development|test`, `DATABASE_URL` is configured and `DEPSCOPE_DEV_USER_ID` is a valid UUID.
- When the demo identity is enabled, HTTP binds **127.0.0.1 only**. A configurable dev user is **not authentication**. Do not use reverse-proxies, tunnel tools or share this service publicly.
- Authentication, OAuth/GitHub integration, rate limits and deployed multiuser authorization will be implemented in M1.6/M7. Until then production M1.3 CRUD is intentionally disabled.
- `owner_id` is derived from the configured local identity; it is never accepted from client JSON. DB queries are owner-scoped; missing and unauthorized resources return 404.
- Only `https://github.com/owner/repo(.git)` is accepted for `repository_url` in the MVP. **No repo is fetched or cloned** at M1.3. M1.5 must still validate download/clone targets and use isolated scanners.
- Migration scripts are unchanged from M1.2. No AutoMigrate at request handling.
- The Go module name `scanova/backend` remains unchanged for now to avoid breaking imports across existing branches, while the public product name is **DEPSCOPE**.

## HTTP routes

| Method | Path | HTTP success | Description |
|---|---|---:|---|
| `GET` | `/health` | 200 | Process liveness (`depscope-backend`) |
| `GET` | `/ready` | 200 or 503 | PostgreSQL readiness |
| `GET` | `/api/v1/ping` | 200 | API version smoke test |
| `POST` | `/api/v1/projects` | 201 | Create project (owner from dev user) |
| `GET` | `/api/v1/projects?limit=20&offset=0` | 200 | Paginated projects for owner |
| `GET` | `/api/v1/projects/{project_id}` | 200 | Read owned project |
| `PATCH` | `/api/v1/projects/{project_id}` | 200 | Update name, GitHub URL or default branch |
| `POST` | `/api/v1/projects/{project_id}/scans` | 202 | Create **unscheduled** pending scan record |
| `GET` | `/api/v1/scans/{scan_id}` | 200 | Read scan state |
| `GET` | `/api/v1/scans/{scan_id}/tasks` | 200 | Read stored scan tasks (empty until M1.4) |
| `GET` | `/api/v1/scans/{scan_id}/findings` | 200 | Read stored findings, with filters/pagination |
| `GET` | `/api/v1/scans/{scan_id}/sbom` | 200 | Read SBOM document metadata and stored components |
| `GET` | `/api/v1/scans/{scan_id}/risk-summary` | 200 or 404 | Read **stored** risk assessment (M6 computes later) |

### `POST /api/v1/projects`

Content-Type: `application/json` (up to 64 KiB)

```json
{
  "name": "DEPSCOPE Self Scan",
  "repository_url": "https://github.com/Mariam-ma11/supply-chain-security-platform",
  "default_branch": "main"
}
```

- `name`: required 1..200 bytes, no control characters.
- `repository_url`: required, exact GitHub HTTPS URL, no user info, tokens, query strings or fragments.
- `default_branch`: optional; defaults to `main`; validates Git branch name constraints.
- Response: **201** `{"project": { ... }}` with `Location` header. `id`/`owner_id` are server-generated.

### `PATCH /api/v1/projects/{uuid}`

```json
{"name":"My renamed project"}
```

Send one or more supported fields only; unknown fields and empty patches fail with 400.

### `POST /api/v1/projects/{uuid}/scans`

```json
{"commit_sha":"abc1234"}
```

Body is optional. `commit_sha` must be 7..64 hexadecimal characters when given. Response: **202**

```json
{
  "scan": {
    "id": "<generated-uuid>",
    "project_id": "<project-uuid>",
    "status": "pending"
  },
  "execution_state": "not_scheduled"
}
```

The JSON above omits optional timestamps and fields for readability. **M1.3 does not run scanners, create tasks, download source code or calculate risk**; M1.4 and M1.5 add those capabilities.

### `GET /api/v1/scans/{uuid}/findings`

Supported query parameters:
- `severity`: `CRITICAL | HIGH | MEDIUM | LOW | INFO | UNKNOWN`
- `scanner_type`: `dependency | sbom | secret | container`
- `limit`: 1..100 (default 20)
- `offset`: 0..1,000,000 (default 0)

Response shape: `{"scan_id":"...", "findings":[], "total":0, "limit":20, "offset":0}`. An empty array indicates no **stored** findings, not proof that the repository is secure or has been scanned.

### `GET /api/v1/scans/{uuid}/sbom`

Response shape: `{"scan_id":"...", "documents":[], "components":[]}`. It returns DB metadata and stored components, **not the raw CycloneDX file download**, which is out of scope for M1.3.

### `GET /api/v1/scans/{uuid}/risk-summary`

- `200` with `{ "scan_id":"...", "risk_assessment": { ... } }` if M6 has persisted an assessment.
- `404` with `RISK_NOT_AVAILABLE` if no assessment exists. No fake risk score is returned.

## Error contract

```json
{
  "error": {
    "code": "INVALID_REQUEST",
    "message": "project_id must be a UUID"
  },
  "request_id": "req_<server-generated>"
}
```

400 for validation; 404 for missing/not-owned resource; 405 for wrong method; 500 with generic `DATABASE_ERROR` for DB errors. Internal SQL errors, DSNs, secrets and stack traces are not sent to the client.

## Local acceptance commands

```bash
cd ~/Downloads/supply-chain-security-platform/backend
# Existing M1.2 PostgreSQL volume and credentials are reused.
export APP_ENV=development
export DATABASE_URL='postgres://scanova:scanova_dev_only@127.0.0.1:5432/scanova?sslmode=disable'
docker compose -f docker-compose.db.yml up -d
go run ./cmd/migrate up
export DEPSCOPE_DEV_USER_ID="$(go run ./cmd/devseed)"
echo "$DEPSCOPE_DEV_USER_ID"  # must print a UUID
go run ./cmd/api
```

Open a SECOND terminal for the API commands:

```bash
curl -i http://127.0.0.1:8080/ready
curl -i -X POST http://127.0.0.1:8080/api/v1/projects \
 -H 'Content-Type: application/json' \
 -d '{"name":"DEPSCOPE","repository_url":"https://github.com/Mariam-ma11/supply-chain-security-platform"}'
curl -i http://127.0.0.1:8080/api/v1/projects
```

Copy `id` from the POST project response:

```bash
curl -i -X POST http://127.0.0.1:8080/api/v1/projects/<PROJECT_UUID>/scans \
 -H 'Content-Type: application/json' -d '{}'
```

Copy the resulting `scan.id` and test GET `/api/v1/scans/<SCAN_UUID>`, `/tasks`, `/findings`, `/sbom` and `/risk-summary` (expected 404 until M6 stores risk).

## Automated and database integration tests

```bash
go mod tidy
go test ./...
go build ./...
go vet ./...
```

For DB integration tests, create an **empty disposable** `scanova_test` database, then:

```bash
M1_TEST_DATABASE_URL='postgres://scanova:scanova_dev_only@127.0.0.1:5432/scanova_test?sslmode=disable' \
 go test -tags=integration ./internal/router -v
```

The tests run migration `up` on the disposable database; never use the real `scanova` DB or production. The integration test covers real project/scan writes, persisted listings, and cross-owner access checks.

## Deliverables for the team

- `cmd/devseed`: explicit **local-only** developer identity initializer.
- `internal/handlers`: HTTP handlers + request validation.
- `internal/store`: owner-scoped GORM queries and repository contract.
- `internal/validation`: stdlib validators (UUID, GitHub URL, branch, pagination).
- `internal/router` and `cmd/api`: route registration and DI; previous M1.1/M1.2 routes retained.
- Unit tests and optional PostgreSQL integration test.
- This API contract for M8 Frontend, M6 Risk Engine and M7 DevOps.

**Do not merge to a production deployment** before M1.6 real authentication, authorization hardening, and M7 deployment controls.
