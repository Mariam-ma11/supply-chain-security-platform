# DEPSCOPE M1.6 — Patch installation

This ZIP overlays M1.5 and **does not include your private `.env`, PostgreSQL,
`go.sum` or scanner artifacts**. Prefer the Patch ZIP over replacing the whole
repository. `go.mod` still uses old `scanova/backend` imports by design.

## Setup

1. Confirm **M1.5 merged into main**, then in a clean local repository:

   ```bash
   cd ~/Downloads/supply-chain-security-platform
   git switch main
   git pull --ff-only origin main
   git switch -c feature/m1-security-testing-demo
   ```

2. Extract `DEPSCOPE_M1_6_Patch.zip` to `~/Downloads/DEPSCOPE_M1_6_Patch`.
3. Dry-run and then copy (the `.github` workflow is at repository root):

   ```bash
   rsync -avn ~/Downloads/DEPSCOPE_M1_6_Patch/ ./
   rsync -av ~/Downloads/DEPSCOPE_M1_6_Patch/ ./
   ```

4. Execute quality gates:

   ```bash
   cd backend
   go mod tidy && go test ./... && go test -race ./... && go vet ./... && go build ./...
   ```

5. Read `backend/docs/security/m1-6-security-and-demo.md` for token setup and
   final live scan acceptance. **M1.6 now requires a demo bearer token to run real
   scanners; do not use the old unauthenticated curl commands.**

6. Review `git status`, `git diff --check`, CI; then commit/PR/merge.

Note: Auth is loopback **demo** auth, not production OIDC/JWT. Production CRUD
remains disabled until multi-user authentication and sandboxing are designed.
