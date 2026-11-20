# DEPSCOPE M1.4 — Scan Orchestrator

**Owner:** M1 (Menna)

## Scope

- Four mock scanner types: `dependency`, `sbom`, `secret`, `container`
- PostgreSQL-backed `scan_tasks` with one task per scanner and scan
- Fixed-size goroutine worker pool, atomic claim (`pending` -> `running`)
- Timeouts, result-contract validation, failure/partial aggregation, restart recovery
- M1.4-owned API `POST /api/v1/scans/{scan_id}/execute-mock` (dev/test loopback only)
- `scans.execution_mode` distinguishes `none`, `mock`, `real` (schema migration 000002)

## State machine

```text
M1.3 CreateScan -> scans: pending / execution_mode: none
M1.4 POST execute-mock -> four scan_tasks: pending, scan: pending / mode: mock
worker claims task -> task: running, scan: running
worker finishes -> task: completed | failed | partial
all tasks terminal -> scan: completed | failed | partial
```

### How scan status is computed

- All four tasks `completed` -> `completed`.
- All four tasks `failed`/`cancelled` -> `failed`.
- Mixed terminal outcomes, or any `partial` -> `partial`.
- Any task still `pending` or `running` -> scan remains `running` after a worker starts.

### Durability / concurrency

- Scan row locked during preparation; tasks have DB uniqueness constraint `(scan_id,scanner_type)`.
- Workers atomically claim only `pending` rows; attempts increment once on a successful claim.
- Last-finishing worker finalizes the parent scan transactionally.
- After a crash, `running` mock tasks become `failed` with `INTERRUPTED` and pending mock jobs resume on startup.
- Repeated HTTP requests cannot cause a task to execute more than once.

## Explicit limitations

Mock completion is NOT a security audit. Mock adapters do not access the repository,
filesystem, network, or shell. No findings/SBOM/risk are invented. M1.5 replaces
mocks with isolated real adapters and adds result ingestion. This is a single-process
MVP, not a horizontally scalable production queue. Real authentication is M1.6.
