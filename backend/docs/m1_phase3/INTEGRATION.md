# M1 / Phase 3 — Integration Handoff (Go)

This package is deliberately **additive**, because the team's original `backend/` source is not available in the assistant environment. It will not replace or guess the existing `internal/router`, `internal/orchestrator`, `internal/store`, or `pkg/scannercontract` implementations.

## T01 — API contracts & normalized data
- `types.go`: canonical scanner enums, severity/status models, scan/task/finding/component contracts; validates duplicates and commit SHAs.
- `http.go`: authenticated integration endpoints: `POST /api/v1/phase3/scans`, `GET /api/v1/phase3/scans/{scanID}`, `GET /api/v1/phase3/scans/{scanID}/findings?severity=...`.
- The `POST` is deliberately **synchronous (200)** in this isolated integration kit. Do NOT advertise it as the original backend's asynchronous 202 API. Wire the same Engine and Store into the original durable queue to retain the canonical `POST /projects/{id}/scans` workflow.

## T02 — real scanner orchestration
- `Engine` executes registered scanners concurrently, defaults to four, each with timeout; partial failures are preserved.
- `RealCLIAdapter` runs OSV-Scanner, Syft, Gitleaks, and Trivy with `exec.CommandContext` (no shell); caps output and ignores host credentials.
- Workspace must be an **operator-staged** checkout under the configured workspace root and contain `.git`. Never use a path supplied by HTTP clients. Containers require approved pinned image selection from the backend.
- For M6 malicious package findings, register the actual M6 adapter explicitly. Missing adapters **fail**, not report zero findings.
- The parser retains only an explicit allowlist of safe finding fields. Gitleaks credential values, matches, report paths and evidence contents are never returned or logged.
- **Security boundary:** a local staged checkout alone is not a sandbox. For public operation: isolated unprivileged worker/container/VM, network policy, resource limits, verified access, and separately scoped secrets are required.

## T03 — PostgreSQL persistence
- Apply `migrations/phase3_000001.sql` with the team's existing migration mechanism **after review**. This creates only `m1_p3_*` tables; it does not alter the existing project's tables.
- `SQLStore{DB: sqlDB}` writes scan, task, finding and component records in one transaction. `Get` requires both `scan_id` **and authenticated owner_id**.
- For an original `pgxpool.Pool` use `github.com/jackc/pgx/v5/stdlib`'s `OpenDBFromPool(pool)` to obtain `*sql.DB`, or implement `Store` using M1's current `pgxpool` without duplicating schema. This package itself is dependency-free to enable local tests.
- Do not run migrations automatically in production. Back up the database first; compare columns and indexes with M1's actual schema.

## T04 — authentication, authorization & privacy
- The Phase 3 handler **requires** `WithAuthenticatedUser` to be applied by a *trusted existing backend authentication middleware*. It deliberately does not trust `user_id` fields or arbitrary request headers.
- `Authorizer.CanScan(ctx, userID, projectID)` must confirm project ownership. `OriginalProjectOwnerAuthorizer` includes an **illustrative query** using `projects(project_id, owner_id)`; adapt to the actual schema.
- `Resolver.Resolve` must look up trusted repository+SHA metadata from existing authenticated project store and return an operator-staged checkout. HTTP requests never accept a filesystem path or Docker image directly.
- Do **not** expose existing `DEPSCOPE_DEV_USER_ID`, shared development tokens, local scan bridge, or mock orchestrator publicly.

## T05 — testing & acceptance
- `go test -race ./...` validates contracts, JSON parsing, redaction, partial coverage, cross-user isolation, raw-path rejection, concurrently executed scans and one end-to-end HTTP request using controlled fake adapters.
- Unit tests with fake adapters are **not proof of live scanning**.
- On Mac: run `go run ./cmd/phase3check -backend http://127.0.0.1:8085` (from the kit root) to verify health/readiness and CLI presence; inspect Go startup logs for `mode=mock` vs real mode.
- Before sign-off: actual integration with M1 router/queue, PostgreSQL migration, `go test` in original repo, real scanner CLI execution on an authorized staged repo, negative ownership/auth tests against live server, partial/failure scan tests, and response validation with M8 Frontend.

## Example wiring in the original Go backend (PSEUDOCODE; adapt imports & local interfaces)

```go
// Put this behind the original authenticated Gin middleware.
// userID must come from its VERIFIED server-side session/JWT middleware.
engine := m1phase3.Engine{Adapters: map[m1phase3.ScannerType]m1phase3.Adapter{
    m1phase3.Dependencies: m1phase3.RealCLIAdapter{Type: m1phase3.Dependencies, WorkspaceRoot: operatorStagingRoot},
    m1phase3.SBOM: m1phase3.RealCLIAdapter{Type: m1phase3.SBOM, WorkspaceRoot: operatorStagingRoot},
    m1phase3.Secrets: m1phase3.RealCLIAdapter{Type: m1phase3.Secrets, WorkspaceRoot: operatorStagingRoot},
    m1phase3.Containers: m1phase3.RealCLIAdapter{Type: m1phase3.Containers, WorkspaceRoot: operatorStagingRoot},
}}
api := m1phase3.API{
    Engine: engine,
    Storage: m1phase3.SQLStore{DB: sqlDB},
    Authorization: originalProjectOwnerAuthorizer,
    Resolver: trustedStagedCheckoutResolver,
}
// Gin example (using the existing auth middleware, not a new anonymous route):
// r.Any("/api/v1/phase3/*path", func(c *gin.Context) {
//   id := verifiedUserIDFromOriginalMiddleware(c) // implement
//   c.Request = c.Request.WithContext(m1phase3.WithAuthenticatedUser(c.Request.Context(), id))
//   api.ServeHTTP(c.Writer, c.Request)
// })
```

## Dev vs production

- On user's laptop, existing scanner logs explicitly said `orchestrator_started mode=mock` on 2026-11-23. **Switching mode to real and verifying actual real adapters is REQUIRED** before treating dashboard statistics as real.
- `DEPSCOPE_Fullstack_M8` account gateway currently disables scanning for public production intentionally; do not change this without per-user authorization and hardened workers.
- Real SBOM component relationships, real risk score formula, malicious package adapter, durable retries/queue, reports and production deployment are **integration dependencies**, not completed by this add-on alone.
