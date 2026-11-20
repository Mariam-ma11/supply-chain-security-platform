# SCANOVA – M1.1 Backend Foundation

**Owner:** Menna (M1) • Phase 2 • Go / Gin • Scaffold plus scanner contracts

This is the first of six M1 deliveries. It implements **only** the server foundation, configuration, basic middleware, health/ping routes and scanner contracts. It intentionally does not implement database, project CRUD, scanning orchestration, authentication or running scanners.

## Requirements
- Go **1.23+**
- Internet access on initial setup to download `github.com/gin-gonic/gin` (unless the dependency is cached)

## Setup
```bash
cd backend
cp .env.example .env   # optional reference; the app reads environment variables, not .env files automatically
export APP_ENV=development
export HTTP_PORT=8080
export ALLOWED_ORIGINS=http://localhost:5173
go mod tidy
go run ./cmd/api
```

On Windows PowerShell, set variables using `$env:HTTP_PORT = "8080"`, etc. The app defaults to development, 8080 and localhost:5173 when these variables are absent. `.env.example` documents values; to load `.env` in bash: `set -a; source .env; set +a` (only for trusted local files).

## Verify
```bash
curl -i http://localhost:8080/health
curl -i http://localhost:8080/api/v1/ping
curl -i http://localhost:8080/unknown
curl -i -H 'Origin: http://localhost:5173' http://localhost:8080/health

go build ./...
go test ./...
go vet ./...
```

Expected status codes are 200, 200, and 404. A response includes `X-Request-ID`. Press Ctrl+C to trigger graceful shutdown. Do not commit `.env`.

## Package map
- `cmd/api`: executable entry point
- `internal/config`: environment validation
- `internal/server`: timeouts and graceful shutdown
- `internal/router`: versioned routes
- `internal/middleware`: request ID, structured access logging, CORS and panic recovery
- `pkg/scannercontract`: public Go contract for scanner owners M2–M5
- `docs/contracts`: interface specification and example payloads

## Hand-off to other members
M2–M5 use `pkg/scannercontract` and the JSON examples, review and agree on fields before writing adapters. M7 must supply a safe isolated workspace; `workspace_path` is not a permission grant. M8 can call `/health` and `/api/v1/ping` now; business APIs come in M1.3. M6 consumes `findings` after M1.5.

## Security/scope notes
This is a **development scaffold**, not a production deployment. The M1.6 task adds authentication, authorization, rate limits, security tests and hardened API access. Never expose this scaffold to the public Internet. The code never executes repository files.

## Acceptance checklist
- [ ] `go mod tidy` succeeds
- [ ] `go build ./...` succeeds
- [ ] `go test ./...` succeeds
- [ ] `/health` and `/api/v1/ping` return HTTP 200
- [ ] Unknown route returns structured 404
- [ ] CORS allows configured origins only
- [ ] Request ID is present and recovery works
- [ ] Ctrl+C shuts down the server
- [ ] Scanner fixtures validate and are shared with M2–M5
- [ ] PR `feature/m1-backend-foundation` reviewed and merged

## Delivery validation
See `DELIVERY_STATUS.md` for what was and was not verified before handoff. Commit the generated `go.sum` after `go mod tidy`.
