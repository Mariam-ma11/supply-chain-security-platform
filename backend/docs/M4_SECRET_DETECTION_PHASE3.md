# DEPSCOPE — M4 Phase 3: Secure Findings Integration

Scope: a Go-only incremental patch, based on the saved M2.5 backend. Existing M1 orchestration, risk bridge, PostgreSQL schema and API are intentionally not replaced. Apply only on a clean feature branch based on the team's integrated backend; do not merge blindly.

## T01 — Scanner/orchestrator integration
Reuse the existing `scanners.New(Secret, ...)` and `Engine.execute` / `FinishWithResult` pipeline. Enable CLI `--redact=100`, reject missing/invalid reports instead of treating them as clean, keep the private temporary report directory and cleanup. `TestM4Phase3OrchestratorHandoff` checks successful handoff and failure without logging the synthetic canary.

## T02 — Unified findings
Normalize only rule, repository-relative path and line metadata. Use a SHA-256 identifier over rule/path/line rather than the external Gitleaks fingerprint. Deduplicate same rule and location within a scan. Absolute paths inside the workspace are relativized; invalid or known sensitive paths are replaced with `[REDACTED]`. Findings use `secret`, `HIGH`, and constant evidence `[REDACTED]`. Severity is a provisional classification, not a final risk score.

## T03 — PostgreSQL persistence
Reuse existing transactional `FinishWithResult` and findings table, linked by scan ID/task ID. The shared `Result.Validate` now rejects unsafe secret payload shapes at orchestration and persistence boundaries; DB evidence is also forced to `[REDACTED]` by the existing store. No schema migration or risk-scoring replacement is necessary. The integration test verifies rejection, rollback, deduplication and redacted persisted metadata. Use an isolated disposable `scanova_test` database; it applies migrations then rolls back fixture records. No production DB is used.

## T04 — Secret handling
No raw Match, Secret, Line, Description, Fingerprint or CLI diagnostics are passed as evidence. Known raw values present in rule/path metadata are suppressed; report output is private and deleted on normal return. This is not a proof against arbitrary secrets embedded in filenames/rule IDs, malicious custom scanner configs, or machine crashes. The workspace and scanner configuration must be operator-trusted. Existing historical results are not rewritten. Same rule/path/line matches collapse (including distinct matches on the same line), and identity changes from the Phase 2 fingerprint; historical scans are not deduplicated across versions.

## T05 — Testing
```
go test ./internal/scanners ./pkg/scannercontract -count=1 -v
go test ./internal/orchestrator -run '^TestM4Phase3' -count=1 -v
go test ./... -count=1
go vet ./...
```
The real Gitleaks test skips if the binary is absent. To run the DB test with an explicitly created disposable loopback database (replace the example placeholders, never reuse production credentials):
```
M4_TEST_DATABASE_URL='postgres://TEST_USER:TEST_PASSWORD@127.0.0.1:5432/scanova_test?sslmode=disable' \
  go test -tags integration ./internal/orchestrator -run '^TestM4Phase3PostgresPersistence$' -count=1 -v
```
An integration SKIP is not a pass. The real-Gitleaks test uses a synthetic custom rule and a synthetic fixture only. The DB test uses a fake CLI, not the installed Gitleaks binary. Final combined real CLI + DB + HTTP API and M1 risk-bridge acceptance must be verified on the team's current checkout. No changes pushed to GitHub by this package.
