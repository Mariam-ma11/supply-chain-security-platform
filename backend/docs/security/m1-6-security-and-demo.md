# DEPSCOPE M1.6 — Security, Verification & Final Demo

## Scope
This phase **hardens a loopback-only academic demo**. It does not add a production
identity provider or authorize processing of untrusted repositories. Production
CRUD/scanning remains intentionally unavailable until a proper multi-tenant
authentication design (OIDC/JWT, verified issuer/audience, owner scope) and
isolated execution infrastructure are implemented.

### Security controls added

1. **Local demo bearer guard.** `DEPSCOPE_DEMO_API_TOKEN` (minimum 32 bytes)
   is validated with constant-time comparison. The token is required whenever
   real scanners are enabled, and may optionally guard mock-only demos.
   Requests without a token get 401; `/health` and `/ready` remain public.
2. **Fail closed in production.** Demo user and demo token rejected in production.
   CRUD and scans remain unregistered in production mode.
3. **Transport & browser headers.** CSP, `nosniff`, DENY framing, no-referrer,
   `Cache-Control: no-store`, and maximum HTTP header size.
4. **Local rate limiting.** Per TCP peer IP, in-memory 120 requests per minute
   by default; returns HTTP 429. This does not replace a gateway limiter.
5. **Existing M1.3–M1.5 controls retained.** Owner checks via repository,
   strict UUID/JSON validation, request IDs, query limits, no raw secrets in
   findings, bounded CLI output, timeout / recovery and private artifacts.

### Limits / threat model

- Static bearer tokens are **only for a single-operator local demonstration**;
  they have no rotation/revocation/multi-user support. Do not deploy publicly.
- Dev mode binds to `127.0.0.1`; never expose it via port forwarding,
  public reverse proxies or tunnels.
- Scan target is an **operator-approved local checkout**. Do not scan arbitrary
  user-supplied repositories; the current CLI processes are not sandboxed.
- The rate limiter is in-process only; it is not shared across instances.
- The CLI may still require network access to vulnerability feeds; tests with
  installed tools are necessary before claiming end-to-end success.

## Start authenticated local demo (Mac)

```bash
cd ~/Downloads/supply-chain-security-platform/backend
export APP_ENV=development
export DATABASE_URL='postgres://scanova:scanova_dev_only@127.0.0.1:5432/scanova?sslmode=disable'
export DEPSCOPE_DEV_USER_ID="$(go run ./cmd/devseed)"
# Generate a private local demo token outside the Git repository.
umask 077
mkdir -p "$HOME/.config/depscope"
if [ ! -s "$HOME/.config/depscope/demo.token" ]; then
  openssl rand -hex 32 > "$HOME/.config/depscope/demo.token"
fi
chmod 600 "$HOME/.config/depscope/demo.token"
export DEPSCOPE_DEMO_API_TOKEN="$(cat "$HOME/.config/depscope/demo.token")"
export DEPSCOPE_REAL_SCAN_ENABLED=true
export DEPSCOPE_SCAN_WORKSPACE="$HOME/Downloads/supply-chain-security-platform"
export DEPSCOPE_ARTIFACT_DIR="$HOME/Downloads/depscope-private-artifacts"
export DEPSCOPE_CONTAINER_IMAGE="postgres:16-alpine"
export REAL_TASK_TIMEOUT=180s
mkdir -p "$DEPSCOPE_ARTIFACT_DIR" && chmod 700 "$DEPSCOPE_ARTIFACT_DIR"
HTTP_PORT=8083 go run ./cmd/api
```

Use a separate terminal to run the acceptance script. Read the **same**
private token file; do not post it in chats or CI logs:

```bash
cd ~/Downloads/supply-chain-security-platform/backend
export DEPSCOPE_DEMO_API_TOKEN="$(cat "$HOME/.config/depscope/demo.token")"
export DEPSCOPE_DEMO_PROJECT_ID='2fbb9555-769d-4ebf-991f-896e3d9b81c9'
export DEPSCOPE_DEMO_URL='http://127.0.0.1:8083'
python3 scripts/m1_6_demo.py
```

The token is **not** a production credential. Its private file resides outside
the repo, should be chmod 600, and must never be committed. For a fresh token,
delete the file after stopping the server and regenerate it before restarting.
Run the demo from a private terminal and avoid writing the token to shell
history or a shared document. If an old
API server is already listening on port 8083, stop it first or use a different
free loopback port in both processes.

## Quality gates

```bash
cd backend
go mod tidy
go test ./...
go test -race ./...
go vet ./...
go build ./...
```

Optional database integration suite (requires **disposable** database named
`scanova_test` and `M1_TEST_DATABASE_URL`):

```bash
go test -tags=integration ./...
```

Do not run the integration suite against the regular developer database: tests
must use a dedicated disposable database. CI executes unit/race/vet/format
checks; production deployment remains out of scope.

## Demo evidence checklist

- API starts on loopback, PostgreSQL `/ready` returns 200.
- Missing bearer token on `/api/v1/projects` returns 401.
- Valid bearer allows creating a scan; raw token never logged.
- Four real tasks execute; container image is configured and accessible.
- Findings total and SBOM document metadata persisted; no plaintext secrets.
- Duplicate scan execution rejected with 409; auth failures return 401.
- `go test`, `go test -race`, `go vet`, `go build`, and CI checks green.
- Pull request reviewed and merged after the above verification.
