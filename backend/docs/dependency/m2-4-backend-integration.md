# M2.4 — Go backend integration and PostgreSQL results

**Status:** implementation ready, final DB/API acceptance required on developer Mac.

## Flow

1. M1.4 real orchestrator claims exactly one `dependency` task.
2. M1.5 real OSV CLI runs **once** on the pre-approved local workspace.
3. M2.2 inventories manifests and matches the OSV findings against exact package versions.
4. M2.3 normalizes aliases, deduplicates advisories, prioritizes by reported severity, and optionally fetches public OSV advisory metadata.
5. M2.4 turns processed records into the existing `scannercontract.Result.Findings`, with the **full** M2.3 report attached as `dependency_analysis`.
6. M1.5 PostgresStore saves Findings **and** the full M2.3 JSONB report in the same task-finalization transaction.
7. Existing `/findings?scanner_type=dependency` returns deduplicated, normalized findings; new `/dependency-analysis` route returns detailed aliases, relationship, matching evidence, fix caveats, and priorities.

## Security / compatibility

- The existing mock route, all 3 other real scanners, and old M1.5 scans are unchanged.
- DB migration `000003_dependency_analysis_report` is required **before** enabling M2.4.
- Opt-in `DEPSCOPE_M2_INTEGRATION_ENABLED=true`, **only** alongside `DEPSCOPE_REAL_SCAN_ENABLED=true`.
- `DEPSCOPE_M2_METADATA_MODE=offline` is the fast default; online mode contacts `api.osv.dev` with **public advisory IDs only**, and may require a longer `REAL_TASK_TIMEOUT`.
- Missing OSV fixes and UNKNOWN severity are not guessed; `fixed_version` in the report is a reported OSV range endpoint, not an independently proven upgrade recommendation.
- Access to the report uses the existing development-only Bearer guard and project-owner check. No production auth or untrusted repository execution is introduced.
- M2.2's `go.mod // indirect` classification is based on manifest metadata, not a full Go dependency reachability graph.
- Old scans have no M2.4 report and GET returns `404 ANALYSIS_NOT_AVAILABLE`.

## Mac acceptance

```bash
cd ~/Downloads/supply-chain-security-platform/backend
export DATABASE_URL='postgres://scanova:scanova_dev_only@127.0.0.1:5432/scanova?sslmode=disable'
go run ./cmd/migrate up
# Confirm 000003 applied, BEFORE starting the API.
export APP_ENV=development
export DEPSCOPE_DEV_USER_ID="$(go run ./cmd/devseed)"
export DEPSCOPE_DEMO_API_TOKEN="$(cat "$HOME/.config/depscope/demo.token")"
export DEPSCOPE_REAL_SCAN_ENABLED=true
export DEPSCOPE_M2_INTEGRATION_ENABLED=true
export DEPSCOPE_M2_METADATA_MODE=online
export DEPSCOPE_SCAN_WORKSPACE="$HOME/Downloads/supply-chain-security-platform"
export DEPSCOPE_ARTIFACT_DIR="$HOME/Downloads/depscope-private-artifacts"
export DEPSCOPE_CONTAINER_IMAGE="postgres:16-alpine"
export REAL_TASK_TIMEOUT=300s
HTTP_PORT=8085 go run ./cmd/api
```

In another terminal create a new scan, call `POST /scans/{id}/execute-real`, poll status, then GET:

```
GET /api/v1/scans/{id}/dependency-analysis
GET /api/v1/scans/{id}/findings?scanner_type=dependency
```

Both require `Authorization: Bearer <local demo token>`; do **not** paste token values into chat, logs, or Git. For local acceptance require dependency task completed, nonempty processed findings, and report `schema_version=m2.3-v1`.
