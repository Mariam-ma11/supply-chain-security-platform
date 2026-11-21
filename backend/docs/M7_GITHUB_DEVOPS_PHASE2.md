# DEPSCOPE — M7 GitHub Integration & DevOps (Phase 2)

## Task 1 — GitHub Integration & Repository Connection

- Go package: `backend/internal/githubintegration`.
- CLI: `backend/cmd/m7-github-connect` (optional manual smoke test).
- Validates explicit `OWNER/REPO` input, authenticates to GitHub REST API, and
  verifies both repository metadata **and** Contents:read permission.
- Returns safe metadata: immutable GitHub repository ID, canonical full name,
  default branch, private/archived status, and confirmed read access.
- Uses the official `https://api.github.com` endpoint with a strict timeout;
  prevents token forwarding on redirects and suppresses response-body leakage.
- Does not save tokens, copy source code, modify repositories, or register
  webhooks. An empty or inaccessible repository is reported as not ready.
- Works with a short-lived GitHub App installation access token or a scoped
  personal access token supplied through `DEPSCOPE_GITHUB_TOKEN` **only**.
- Safe offline test suite uses `httptest` and synthetic secrets. No GitHub
  credential is needed for automated tests.

### Manual live connection (optional; not required for Task 1 tests)

Run from `backend/` with a **least-privilege, short-lived** credential stored
in your terminal environment, never pasted into code, chat, or `.env` tracked
by Git. The token should have repository Metadata:read and Contents:read.

```sh
# Set DEPSCOPE_GITHUB_TOKEN locally using your secret manager, then:
go run ./cmd/m7-github-connect OWNER/REPO
```

### Acceptance and scope

`go test ./internal/githubintegration -v -count=1` plus full backend tests
and `go vet ./...`. Real private-repository access needs an explicitly
configured credential; success is never claimed from mocked tests alone.

**Later tasks:** webhook signature verification and event ingestion (Task 2),
scan trigger orchestration (Task 3), CI/CD (Task 4), container deployment
(Task 5), and final end-to-end tests and GitHub delivery (Task 6). Database
registration/ownership of a connected repository is not implemented here;
that will be part of later authenticated integration work.

## Task 2 — GitHub Webhooks & Event Handling

- `internal/githubintegration/webhooks.go` adds a production-ready,
  reusable Go `http.Handler` for **one configured repository**.
- It enforces POST + JSON, bounded payload, valid `X-GitHub-Delivery` GUID,
  and **HMAC-SHA256 over unchanged request bytes** using
  `X-Hub-Signature-256`, compared with `hmac.Equal`.
- It validates signed repository identity, accepts `push` branch updates
  and selected `pull_request` actions (`opened`, `reopened`, `synchronize`),
  and ignores ping / unrelated actions. Pull-request content is explicitly
  marked untrusted and is **never executed** by this component.
- It emits minimal verified event metadata to an injected `VerifiedWebhookSink`,
  making the next-phase scheduling integration explicit and testable.
- It suppresses HMAC/sink/internal errors, and provides synchronized,
  bounded **in-process** replay protection by delivery ID; a failed sink
  can be safely retried.
- Tests cover invalid/missing signatures, tampered payloads, oversized
  requests, wrong repositories, unsupported events, duplicate deliveries,
  concurrency, retries and redaction. All tests use synthetic webhooks;
  no real GitHub token, external delivery, or public server is required.

**Honest scope:** Task 2 implements and tests the webhook reception **module**,
not an exposed application route or registered GitHub webhook. Task 3 must
connect its sink to durable, idempotent scan orchestration (including a
persistent delivery-id ledger for multi-worker use) and securely register
an inbound route. The webhook secret must be supplied through deployment
configuration, never committed to Git.

Official guidance: https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries

## M7 Tasks 3-6 — Verified delivery

### Task 3: Automated scan trigger (Go)

- `internal/githubintegration/trigger.go` connects **verified GitHub webhook push events** on one trusted branch to DEPSCOPE's `POST /api/v1/projects/:project_id/scans` endpoint.
- Rejects untrusted pull requests, wrong branches, forged repositories and malformed events from privileged scan scheduling.
- Uses a bearer service token supplied **only at runtime**, bounded timeouts and refused HTTP redirects. Tokens are not written to disk or printed.
- A private per-commit delivery journal suppresses repeat requests on a **single deployment**, including process restarts; a failed backend call leaves the event retryable.
- In-process tests exercise signed GitHub webhook -> HTTP backend mock, replay suppression, branch restrictions, error sanitization, and restart behavior.

### Task 4: GitHub Actions CI/CD

- `.github/workflows/depscope-m7-ci.yml` runs Go regression tests, `go vet` and builds the API + webhook receiver on pushes/PRs, with `contents: read` permission only.
- No production secrets are needed for the CI tests. GitHub Actions activates subject to repository settings and branch merge/PR review.

### Task 5: Container deployment

- `backend/Dockerfile.m7` builds the webhook receiver in Go and runs it non-root. `docker-compose.m7.yml` has one instance, read-only root filesystem, dropped Linux capabilities, state volume, and localhost-bound port.
- `backend/Dockerfile.m7.dockerignore` excludes repository history and common credential files from the image build context.
- Runtime endpoints: `POST /github/webhooks` and `GET /healthz`. Expose through a TLS reverse proxy for real GitHub delivery.

### Task 6: Verification and delivery

- Go tests cover Task 1 GitHub API permissions, Task 2 signatures/event handling, Task 3 trigger/journaling, plus full `go test ./...`, `go vet ./...` and webhook service build.
- Deliver M7-owned files in `feat/m7-github-integration-phase2` for PR review.

### Deployment & future integration limitations (not yet claimed complete)

1. **No live GitHub webhook or real GitHub token has been configured/tested.** Deployment requires GitHub webhook registration, a secret, project ID, and service token.
2. Scan trigger calls the existing project scan API with `{}`. The deployed backend must be verified to start a **real security scan** and pin the **correct commit** rather than merely accepting scan creation.
3. Pull-request events are authenticated and normalized but deliberately **not executed** in the privileged scanning environment. Secure, isolated PR scans remain future work.
4. The persistent delivery journal is **single-instance**, not a distributed transactional queue; a crash after the API accepts a scan but before the journal is written can cause a retry. Exactly-once multi-replica scheduling remains future work.
5. The Docker image/build and GitHub Actions workflow are delivery configurations, **not evidence of public deployment or successful CI on GitHub**. HTTPS is required for non-loopback backend URLs.
