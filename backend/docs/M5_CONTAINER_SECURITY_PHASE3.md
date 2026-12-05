# DEPSCOPE — M5 Container Security — Phase 3

Proposed implementation and verification scope. The original detailed Phase 3 specification was not available. Phase 2 Trivy normalization and database/API integration are reused, not replaced. M1 Phase 3 is a required dependency.

| Task | Deliverable | Acceptance |
| --- | --- | --- |
| 1 | Existing Trivy adapter composed with M1 orchestration | Four real tasks complete on a fresh scan, including container |
| 2 | Conservative operator-supplied Docker/OCI reference syntax validation before invoking Trivy | Reject malformed refs/options/paths/credential-like strings; scanner not invoked; error does not echo input |
| 3 | Stable normalized findings and existing M1 risk-summary integration | Deterministic fixture IDs, no raw canary, fresh risk summary and severity totals match findings |
| 4 | Existing authorized findings API data contract for dashboard consumers | Pagination, unique container IDs, CVE and misconfiguration categories, demo bearer guard |
| 5 | Regression, integration compilation, documentation and reviewable branch | Go tests, vet, local live verification, commit and push only after explicit publication command |

## Run

`bash run.sh prepare` creates a separate worktree and merges existing M1/M5 dependencies; it never switches your original checkout or force-pushes. If source anchors differ or merges conflict, stop and reconcile instead of guessing. The target branch includes required dependency history; review the PR against the appropriate integration base. All new application/verification code is Go. The script requires Git, Go and Trivy. Docker/PostgreSQL and the remaining scanner tools are needed for a real scan. The original M1 database migrations must be applied to the local demo database using the existing project process.

Start the local API from `~/Downloads/depscope-m5-phase3-worktree/backend` using the team's established dev environment, with real scanning enabled, a staged Git workspace, private artifact directory and `DEPSCOPE_CONTAINER_IMAGE=alpine:3.17.1`. Never point it at production. The demo token file must match this API. Do not execute the scanned image. Configure `DEPSCOPE_VERIFY_PROJECT` with the local authorized demo project ID and `DEPSCOPE_M5_CONFIRM_LOCAL=yes` before `bash run.sh verify`. The verifier creates a fresh real scan, waits for four scanner tasks, and checks the API and risk summary. Counts vary with the vulnerability database. Run `bash run.sh publish` only after verification on this exact worktree succeeds and the changes are reviewed. Publication checks a local receipt against HEAD and the six delivery file hashes; it does not prove which binary served the API.

## Boundaries

- Validation is conservative syntax checking only; operator approval and network/registry policy remain external. IPv6 registry literals and non-sha256 digests are intentionally unsupported by this policy. No new user-controlled image endpoint is introduced.
- Existing M1 risk policy is reused; no new scoring policy is invented. Exact severity counts are checked against the API. Missing or different response contracts require reconciliation, not fabricated success.
- The live verifier tests the local API and persistence observable through it. It does not establish production authorization, browser rendering, or exact server build provenance. Existing Phase 2 database and cross-owner integration tests can be run separately against disposable PostgreSQL. Compile-only integration checks are not actual database execution.
- Fixtures are synthetic unit-test data only. Live counts are never hard-coded. No live results, credentials, scan artifacts or tokens are committed.
- Until the local verification and publication commands succeed, do not claim all five tasks are complete or uploaded.
