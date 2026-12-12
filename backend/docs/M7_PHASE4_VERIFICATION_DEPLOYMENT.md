# M7 Phase 4 — Verification, Stability & Deployment Readiness

Owner: M7 — GitHub Integration & DevOps

This phase verifies the existing M7 integration and prepares a controlled deployment handoff. It does **not** publish a production service, register a public webhook, create credentials, or claim a live GitHub delivery.

## T01 — GitHub Repository Integration

Automated tests use a local HTTP test server and synthetic credentials; they do not need a real GitHub token.

Coverage:
- Validate OWNER/REPO input before network access.
- Confirm repository identity and Contents:read access; metadata-only access is not treated as scan permission.
- Reject malformed API responses, redirects, unauthorized/forbidden responses and token leakage.
- Verify webhook HMAC-SHA256 over the original raw request bytes.
- Reject invalid signatures, delivery IDs, repository identities, malformed commit SHAs and oversized payloads.
- Normalize push / pull-request events and mark pull-request heads as untrusted.
- Ignore unrelated GitHub events.

Command:
```bash
cd backend
go test ./internal/githubintegration -count=1 -v
```

A mocked API test proves client behavior, not that a live GitHub App or PAT has been granted the required permissions. A live repository connection is a separate operator-approved check.

## T02 — CI/CD Pipeline Verification

Workflow: `.github/workflows/depscope-m7-ci.yml`

The pipeline performs:
1. Go regression tests.
2. Race detection for the GitHub integration package.
3. `go vet ./...`.
4. Build of the API and M7 webhook receiver.
5. Docker image build and isolated container health smoke test.
6. Compose syntax validation.

CI uses read-only repository permissions and synthetic values. It does not deploy, publish an image, use production secrets, or register GitHub webhooks.

Run locally:
```bash
bash backend/scripts/m7_phase4_acceptance.sh
```

A successful local run is not a substitute for a successful GitHub Actions run on the final commit. Check the Actions run attached to the branch commit before marking CI accepted.

## T03 — Docker Runtime & Scan Isolation

The M7 receiver container is configured with:
- Non-root UID/GID 65532.
- Read-only root filesystem.
- All Linux capabilities dropped.
- `no-new-privileges`.
- A dedicated persistent volume for delivery journal state.
- A loopback-only host port binding.
- A health check at `GET /healthz`.

The Docker smoke script builds and starts the receiver with synthetic credentials and no network. This proves container startup and health handling only; it does not prove a live webhook or a real scan.

The Compose configuration intentionally defaults to `M7_SCAN_MODE=create_only`. The existing `real` mode is a local-only workflow requiring the backend and receiver to share a trusted checkout and loopback API access. Do not switch the Compose service to real mode until a dedicated isolated workspace service and network model are implemented and tested. Do not mount arbitrary pull-request workspaces into the privileged receiver.

## T04 — Stability & Error Handling

The regression suite covers:
- Invalid HMAC and malformed webhook payloads.
- Wrong repository, branch and commit values.
- Oversized payload rejection.
- Duplicate and concurrent delivery handling.
- Retry after a failed sink/backend request.
- Backend error redaction; tokens and raw internal errors must not be returned.
- Redirect rejection and bounded HTTP request timeouts.
- Race detection for webhook and trigger code.

Operational response:
- HTTP 401/403: check webhook secret and configured repository identity; do not weaken signature checks.
- HTTP 413/415/400: inspect event size, content type and payload shape without logging secrets.
- HTTP 503: backend or scan sink unavailable; allow GitHub redelivery and inspect sanitized service logs.
- Duplicate delivery: confirm the journal and scan record before any manual retry.
- Container unhealthy: inspect container health and sanitized logs; do not delete the delivery volume to force a retry.

The delivery journal is single-instance. This phase does not claim distributed exactly-once processing across multiple replicas.

## T05 — Phase 5 Deployment Preparation

### Required runtime values

Provide these through a secret manager or a private deployment environment file:
- `M7_GITHUB_REPOSITORY`
- `M7_TRUSTED_BRANCH_REF`
- `M7_DEPSCOPE_PROJECT_ID`
- `M7_BACKEND_BASE_URL`
- `M7_SERVICE_TOKEN`
- `M7_WEBHOOK_SECRET`
- `M7_DELIVERY_STATE_DIR`
- `M7_LISTEN_ADDR`

A non-secret example template is available at `backend/.env.m7.example`. Never commit the populated file.

### Deployment sequence for the next phase

1. Confirm the target backend URL, project ID, repository ID and trusted branch with the project owner.
2. Create a dedicated runtime identity with the minimum scan-creation permission.
3. Generate a high-entropy webhook secret and store both secrets in the deployment secret manager.
4. Deploy the receiver behind an HTTPS reverse proxy; do not expose port 8091 directly to the public internet.
5. Persist and back up the delivery journal volume with restrictive permissions.
6. Configure the GitHub webhook for the required push event and the exact HTTPS receiver URL.
7. Send a controlled test delivery and verify the signature, accepted response and one expected scan record.
8. Monitor health, error rate, redelivery and duplicate behavior before expanding access.

### Explicit deployment blockers / boundaries

- No public endpoint, TLS certificate, DNS, production secret, GitHub webhook registration or production deployment has been created by this phase.
- The current scan API trigger is create-only by default; end-to-end scanner execution and commit pinning must be proven in the target environment.
- The local real-scan path is not a general remote scanning service and does not provide per-scan immutable workspaces.
- The delivery journal is single-instance, not a distributed queue.
- Production authentication, secret rotation, backup/restore drills, multi-replica idempotency and deployment rollback need owner-approved Phase 5 implementation.

## Acceptance checklist

- [ ] T01 GitHub integration tests pass.
- [ ] T02 GitHub Actions succeeds on the final Phase 4 commit.
- [ ] T03 Docker build, non-root/read-only smoke test and Compose validation pass.
- [ ] T04 race tests and full regression suite pass.
- [ ] T05 deployment variables, secret ownership, HTTPS endpoint and rollback owner are agreed for Phase 5.

Do not mark Phase 4 production-deployed based on mocked tests or Compose validation alone.
