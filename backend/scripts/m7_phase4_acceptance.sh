#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT/backend"

echo "[T01] GitHub repository client and webhook integration tests"
go test ./internal/githubintegration -count=1 -v

echo "[T02] Full backend regression suite"
go test ./... -count=1

echo "[T03/T04] Race detection for GitHub integration and webhook delivery"
go test -race ./internal/githubintegration -count=1

echo "[T04] Static analysis"
go vet ./...

echo "[T02] Build API and webhook receiver"
go build -trimpath -o /tmp/depscope-api-phase4 ./cmd/api
go build -trimpath -o /tmp/depscope-m7-webhook-phase4 ./cmd/m7-webhook-server

echo "[T05] Validate deployment Compose model with synthetic values only"
cd "$ROOT"
export M7_GITHUB_REPOSITORY="example/depscope-test"
export M7_TRUSTED_BRANCH_REF="refs/heads/main"
export M7_DEPSCOPE_PROJECT_ID="11111111-2222-4333-8444-555555555555"
export M7_BACKEND_BASE_URL="https://example.invalid"
export M7_SERVICE_TOKEN="SYNTHETIC_CI_SERVICE_TOKEN_NOT_REAL"
export M7_WEBHOOK_SECRET="SYNTHETIC_CI_WEBHOOK_SECRET_NOT_REAL"
docker compose --env-file /dev/null -f docker-compose.m7.yml config -q

echo "PASS: M7 Phase 4 acceptance checks completed."
echo "NOTE: Compose validation is configuration-only; it does not deploy or receive live GitHub webhooks."
