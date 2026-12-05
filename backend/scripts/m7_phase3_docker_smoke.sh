#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
export M7_GITHUB_REPOSITORY=Mariam-ma11/supply-chain-security-platform
export M7_TRUSTED_BRANCH_REF=refs/heads/main
export M7_DEPSCOPE_PROJECT_ID=2fbb9555-769d-4ebf-991f-896e3d9b81c9
export M7_BACKEND_BASE_URL=https://example.invalid
export M7_SERVICE_TOKEN=synthetic-ci-service-token-not-real
export M7_WEBHOOK_SECRET=synthetic-ci-webhook-secret-not-real
export M7_SCAN_MODE=create_only
export M7_DELIVERY_STATE_DIR=/var/lib/depscope-m7
export M7_LISTEN_ADDR=:8091
name="depscope-m7-smoke-$$"
image="depscope-m7-phase3-smoke:local"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
# Compose validation does not start any service or access the dummy URL.
docker compose -f docker-compose.m7.yml config -q
version=$(awk '$1=="go" {split($2,v,"."); print v[1]"."v[2]; exit}' backend/go.mod)
[[ "$version" =~ ^[0-9]+\.[0-9]+$ ]] || { echo 'STOP: cannot determine Go version'; exit 1; }
docker build --build-arg "GO_VERSION=$version" -t "$image" -f backend/Dockerfile.m7 .
docker run -d --name "$name" --read-only --cap-drop ALL --security-opt no-new-privileges --user 65532:65532 --tmpfs /var/lib/depscope-m7:rw,noexec,nosuid,nodev,uid=65532,gid=65532,mode=0700 --network none -e M7_GITHUB_REPOSITORY -e M7_TRUSTED_BRANCH_REF -e M7_DEPSCOPE_PROJECT_ID -e M7_BACKEND_BASE_URL -e M7_SERVICE_TOKEN -e M7_WEBHOOK_SECRET -e M7_SCAN_MODE -e M7_DELIVERY_STATE_DIR -e M7_LISTEN_ADDR "$image" >/dev/null
for i in $(seq 1 30); do
 if docker exec "$name" wget -q -O - http://127.0.0.1:8091/healthz | grep -qx ok; then
  echo 'PASS: Docker image, non-root read-only container, isolated health endpoint and Compose syntax (create-only mode)'; exit 0
 fi
 sleep 1
done
docker logs "$name" 2>&1 | tail -20
exit 1
