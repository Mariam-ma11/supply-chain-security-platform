# DEPSCOPE — M1 Phase 4, Task 01: REST API Testing

## Scope
Base: integrated Phase 3 commit `640df08870588609c3fdf98f979be0000de2044b`.
Add deterministic HTTP contract tests against the actual Gin router with an injected
in-memory repository. No database migrations, live scans, network services,
frontend edits, or production authentication changes are part of this task.

## Checks
- Public health, readiness, and ping respond with JSON and a server-generated
  request ID.
- All 13 registered protected project/scan data routes are tested with a missing,
  incorrect, and valid synthetic bearer token; unauthorized requests never
  reach the repository.
- Response codes, required JSON fields, owner/parameter handoff, pagination,
  finding filters, Location headers, and no-store/nosniff headers.
- Malformed/oversized/non-object bodies, unknown keys, trailing JSON, wrong
  content type, invalid UUIDs, URL, branch, commit SHA, and filters.
- Error envelope and request-ID correlation for 400/401/404/405/500/503;
  internal database error details must not appear in the response.
- Optional empty scan body remains accepted. Both execution routes require
  authentication if registered, return 503 for inactive executors, and return
  404 when not registered. No actual scanner runs.

## Defect fixed
The existing JSON decoder accepted literal `null` into the CreateScan request
struct. The regression test observed HTTP 202 instead of HTTP 400 before
the fix. The bounded JSON parser now explicitly accepts an object only,
while preserving optional empty scan requests and rejection of unknown
fields and trailing JSON.

## Verification
From `backend/` with Go 1.23 or a compatible newer toolchain:

```bash
go test ./internal/router -run '^TestM1P4T01' -count=1 -v
go test ./... -count=1
go vet ./...
```

Tested locally with Go 1.23.12. All three commands passed after the fix.
These are router-level contract and default regression tests. They are not
proof of live PostgreSQL integration, production multi-user auth, scan
execution, concurrent throughput, or deployment. Those are for later tasks
and require separate local/integration testing. Never use a production database
for test data.
