# M2.5 — Dependency Scanner QA, regression tests, and delivery

## What is verified

- **M2.1 inventory:** Direct and transitive based on `go.mod // indirect` and root lockfile entries. Not a call graph.
- **M2.2 scanning:** Reuses existing OSV CLI exactly once through M2.4; exact package/version matching required.
- **M2.3 processing:** Alias grouping, consistent severity → P1/P2/P3/P4/P5/REVIEW, duplicate collapse, advisory traceability, reported OSV fixes (without assuming safe upgrade).
- **M2.4 persistence:** A dependency report exists for the fresh scan, returned by protected API, and its normalized findings equal persisted dependency findings across ALL pages, not only `limit=1`.
- **Security:** Local unauthorized/bad bearer probes return 401; API URL must be loopback-only; no tokens/raw findings are printed or written to acceptance evidence.

## Deterministic automated QA (no external tools or DB)

From `backend/`:

```bash
go test ./...
go test -race ./internal/dependencyqa ./internal/dependencyintegration ./internal/vulnerabilityprocessing
go vet ./...
go build ./...
python3 -m unittest discover -s scripts -p 'test_m2_5_acceptance.py' -v
```

Validate an M2.3 report that you generated earlier; *avoid committing the output*:

```bash
go run ./cmd/dependency-validate --input "$HOME/Downloads/depscope-m2-private/m2-3-processed.json"
```

Expected: JSON with `"valid": true`, summary counts, and warnings; UNKNOWN severity/zero findings do not prove a project is safe. An invalid report exits nonzero.

## Live local Mac acceptance (requires existing M2.4 branch merged)

Launch API with the existing M2.4 settings. Use port 8086 if 8085 is already used. Example environment, in first terminal:

```bash
cd ~/Downloads/supply-chain-security-platform/backend
export APP_ENV=development
export DATABASE_URL='postgres://scanova:scanova_dev_only@127.0.0.1:5432/scanova?sslmode=disable'
export DEPSCOPE_DEV_USER_ID="$(go run ./cmd/devseed)"
export DEPSCOPE_DEMO_API_TOKEN="$(cat "$HOME/.config/depscope/demo.token")"
export DEPSCOPE_REAL_SCAN_ENABLED=true
export DEPSCOPE_M2_INTEGRATION_ENABLED=true
export DEPSCOPE_M2_METADATA_MODE=online
export DEPSCOPE_SCAN_WORKSPACE="$HOME/Downloads/supply-chain-security-platform"
export DEPSCOPE_ARTIFACT_DIR="$HOME/Downloads/depscope-private-artifacts"
export DEPSCOPE_CONTAINER_IMAGE='postgres:16-alpine'
export REAL_TASK_TIMEOUT=300s
HTTP_PORT=8086 go run ./cmd/api
```

In **second terminal**:

```bash
cd ~/Downloads/supply-chain-security-platform/backend
export DEPSCOPE_DEMO_API_TOKEN="$(cat "$HOME/.config/depscope/demo.token")"
export DEPSCOPE_DEMO_PROJECT_ID='2fbb9555-769d-4ebf-991f-896e3d9b81c9'
export DEPSCOPE_DEMO_URL='http://127.0.0.1:8086'
python3 scripts/m2_5_acceptance.py --require-all-scanners
```

Expected `PASS: DEPSCOPE M2.5 dependency QA + secured API + PostgreSQL`; evidence restricted to `~/Downloads/depscope-m2-private/m2-5-acceptance.json` (`0600`). It captures aggregate counts, statuses, time and scan ID, never the token or raw findings. The acceptance **creates one new real scan**, which may contact advisory databases over the internet. Use the trusted preconfigured workspace only.

Without `--require-all-scanners`, M2 acceptance only requires `dependency=completed`; the other tools are recorded but not a hard gate. The flag is recommended for a complete integrated demo with Trivy/Syft/Gitleaks configured.

## Demo outline for the TA

1. Inventory `go.mod`: show direct/transitive counts (M2.1).
2. Run OSV once and explain matching (M2.2).
3. Show 62 raw → 43 processed as the *sample run* from Nov 20; actual counts change, so do not hardcode them as acceptance assertions. Explain CVE/GHSA aliases, severity and reported fixes (M2.3).
4. Show protected `/dependency-analysis` endpoint and persisted DB comparison (M2.4).
5. Show M2.5 automated test output, generated private evidence and GitHub Actions checks.

## Limitations / review

- OSV advisories are potential affected-package matches, not verified runtime exploitability.
- `go.mod` indirect classification is heuristic; imported graph not verified.
- Reported OSV fixed events are **not** guaranteed minimum safe/compatible versions; assess lockfile constraints and test upgrades.
- `UNKNOWN` is review-required, **not** safe or zero risk.
- Private local demo auth and workspace are not production-ready or suitable for untrusted repositories.
- Run no scanning against systems without permission; this demo is local and authorized.

## Rollback / recovery

- M2.5 only adds QA tooling, tests, and CI; **no schema migration** and no code path changes to M2.4 API/scanners.
- If M2.5 CI fails, revert the PR without touching existing scans or PostgreSQL data.
- Missing external scanner binaries/network? Run offline tests; mark the live acceptance **blocked**, never as passed.

## Review checklist

- [ ] New tests pass in `go test` and Python unittest.
- [ ] Live acceptance passed on Mac with actual DB and OSV CLI.
- [ ] Unauthorized API requests return 401.
- [ ] All dependency API pages reconciled with processed M2.3 findings.
- [ ] Warnings/unknown severity and fix caveats retained.
- [ ] No tokens, raw findings, `.env` or private artifacts staged.
- [ ] PR reviewed, CI green and no merge conflicts.
