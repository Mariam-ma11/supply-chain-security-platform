# DEPSCOPE / M1.4 delivery status

## Implemented

- Bounded worker pool in Go, with context-based timeout.
- PostgreSQL state transitions for four scanner tasks.
- Scan aggregation into completed / failed / partial.
- Task attempts, timestamps and sanitized error codes.
- Restart recovery for mock tasks (interrupted running tasks fail; pending tasks resume).
- Dev-only `/api/v1/scans/{uuid}/execute-mock` endpoint.
- `execution_mode` DB migration distinguishing mock versus real runs.
- Mock scanners that do not execute third-party tools, access GitHub or analyze source.

## Validation in artifact authoring environment

- `gofmt` completed for all Go changes.
- Standalone engine tests, including mock success, timeout, owner filtering,
  repeated scheduling and race checks, passed with `go test -race` using
  dependency-free file-mode tests.
- **Full `go test ./...`, `go build ./...`, `go vet ./...`, and PostgreSQL integration
  tests have NOT been run in this environment** because external Go modules and
  a PostgreSQL service were not available. Run these on the team's machine.

## Do not claim this is a real security scan

No vulnerabilities, secrets, SBOMs, or risk scores are produced. M1.5 will
add real scanner adapters, isolated workspaces, normalized result persistence.
M1.6 is responsible for production-grade authentication and hardening.
