# DEPSCOPE — M2.5 Testing & Final Delivery

**Owner:** M2 — Dependency Scanner (Logina)

**Status:** Code and deterministic QA tests prepared. Mac acceptance and GitHub PR review still required.

## Deliverables
- `internal/dependencyqa/`: offline, strict consistency validator for M2.3 results (counts, aliases, severity, priorities, duplicates, sources, reported fix provenance).
- `cmd/dependency-validate/`: offline CLI that accepts M2.3 report JSON or an API `analysis` wrapper, prints only aggregate QA metrics.
- `scripts/m2_5_acceptance.py`: opt-in live acceptance: new real scan, local Bearer 401 security probes, /ready, dependency task completion, fetched stored analysis, full paginated findings comparison with PostgreSQL, read stability, private summary-only evidence.
- `scripts/test_m2_5_acceptance.py`: network-free Python helper tests.
- `docs/dependency/m2-5-final-qa.md`: test plan, known limitations, rollback, evidence, PR checklist.
- `.github/workflows/depscope-m2-quality.yml`: optional M2-specific regression CI.

## Acceptance gates
1. `go test ./...` + `go test -race ./internal/dependencyqa ./internal/dependencyintegration ./internal/vulnerabilityprocessing` + `go vet ./...` + `go build ./...` all PASS.
2. `python3 -m unittest discover -s scripts -p 'test_m2_5_acceptance.py' -v` PASS.
3. Validate a local M2.3 report using `go run ./cmd/dependency-validate --input <report.json>`.
4. Apply existing migrations 000001–000003; run with M2.4 enabled, trusted local workspace, Bearer token, and PostgreSQL.
5. `python3 scripts/m2_5_acceptance.py --require-all-scanners` prints `PASS: DEPSCOPE M2.5 dependency QA + secured API + PostgreSQL` and saves restricted aggregate evidence outside Git.
6. Review M2.5 PR checks and merge; no production/third-party-repository security claim.

## Scope exclusions
No scanner tool is reimplemented. No auto-fix, guaranteed exploitability/patch correctness, production login, multi-tenant authorization, sandboxed untrusted execution, or release deployment. OSV metadata and Trivy databases can change between test runs, so reported counts are **not** fixed acceptance assertions.
