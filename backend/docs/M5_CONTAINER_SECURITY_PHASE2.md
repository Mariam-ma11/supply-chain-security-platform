# DEPSCOPE — M5 Container Security | Phase 2

## Task 1 — Trivy Integration

- Reused the existing Go Container scanner adapter and Trivy CLI invocation.
- Verified the operator-approved container image configuration is required.
- Verified JSON output and `vuln,misconfig` scanner flags through an injected fake CLI runner.
- Verified CLI failures do not expose raw scanner output.
- Confirmed the installed Trivy CLI provides the expected image-scan interface.
- Run the scanner tests and full Go regression suite before delivery.

**Scope:** No container image was pulled or scanned in this task. A real image vulnerability scan is Task 2. This task does not prove PostgreSQL/API persistence.

## M5 Task 2 - Real Container Vulnerability Scanning

- Verified Trivy can scan an approved public Alpine container image from the Go scanner adapter.
- Confirmed the scan returns normalized findings with severity through the scanner contract.
- Used synthetic/approved test workspace only; no container was started.
- Live integration test is opt-in (`-tags=m5live`) to avoid public registry access in routine CI.
- Actual vulnerability counts depend on the image and the vulnerability database version.
- Container misconfiguration detection validation is tracked separately under Task 3.

## M5 Task 3 - Misconfiguration Detection

- Enabled `--image-config-scanners misconfig` in the existing Go Trivy image adapter, in addition to `--scanners vuln,misconfig` for embedded IaC files.
- Verified Trivy 0.76+ reports actual container image configuration misconfigurations (e.g., insecure user and image healthcheck policy) against the approved public Alpine test image; the image was never executed.
- Added a deterministic Go adapter argument contract test and a separate opt-in live Trivy integration test (`-tags=m5live`).
- Parsing and risk classification of `Misconfigurations` into DEPSCOPE findings is explicitly **Task 4**, and is not claimed as complete here.
- No database/API integration or deploy action performed.

## M5 Task 4 - Results Parsing & Risk Classification

- Normalized Trivy `Misconfigurations` findings alongside container vulnerabilities into DEPSCOPE's Go finding contract, without double-counting findings already parsed by the existing scanner.
- Preserved severity/risk labels, rule titles and deterministic finding IDs, with image or file context and line number when present.
- Confirmed malformed JSON and unsupported risk categories are rejected instead of silently producing inaccurate results.
- Excluded raw image configuration snippets and rule description evidence from normalized findings.
- Verified real container image misconfigurations reach the Go adapter's normalized scan output using opt-in `m5live` test.
- Re-ran all Go tests and `go vet`. No PostgreSQL/API verification yet; that belongs to Task 5.

## M5 Task 5 - Backend & Database Integration

- Verified that the existing orchestrator persists normalized findings with the scanner type, severity, category, fingerprint, image/file context, and CVE metadata.
- Verified the protected `/api/v1/scans/:scan_id/findings` route points to the PostgreSQL-backed findings repository.
- Added a Go adapter-to-backend contract test proving that one CVE and two image configuration issues are kept distinct, with correct HIGH/LOW risk labels and no raw configuration evidence in scanner JSON.
- Ran existing handler, router, orchestrator, and database Go regression tests.
- A disposable PostgreSQL test may run when a Docker engine is available. Its result is printed separately; the existing generic persistence fixture is **not** a substitute for M5-specific scan -> DB -> API end-to-end verification.
- **Verification boundary:** a real M5-specific PostgreSQL insertion plus authenticated HTTP API retrieval is not yet proven by this script. It remains pending for full end-to-end sign-off.

## M5 Task 5 - macOS Integration Fixture Verification

- Fixed an existing generic integration test fixture that used a non-UUID cross-owner identifier.
- Ran the generic results persistence test with the `integration` build tag on an isolated, disposable localhost-only PostgreSQL database named `scanova_test`.
- On macOS, set a canonical per-test TMPDIR so the strict SBOM symlink validation is tested against a genuinely symlink-free artifact path; the production security validation was not weakened.
- Verified the test reports PASS rather than SKIP, plus full backend Go tests and `go vet`.
- **Scope limitation:** a dedicated M5 Trivy -> PostgreSQL -> authenticated Findings API test is still needed for full container-scanner end-to-end sign-off.

## M5 Task 5 - Verified Live Trivy PostgreSQL Findings

- Real public Alpine image scanned via Trivy CLI and the production Go adapter on a disposable Git checkout.
- Normalized container findings persisted through the orchestrator into a disposable, localhost-only PostgreSQL `scanova_test` database and read back with SQL.
- Verified persisted finding count, CVE and image misconfiguration categories, severity, scan/task attribution, and fingerprint uniqueness.
- Scanner workspace trust checks and SBOM symlink protections remain enabled.
- **Not yet verified:** authenticated HTTP findings API backed by the same test database.

## M5 Task 5 - Verified Findings API on Live Trivy DB

- Integration-tagged external-package (`orchestrator_test`) test avoids the Go `handlers` -> `orchestrator` import cycle, without editing production code.
- Scans public Alpine image through production Trivy/Go adapter, persists normalized findings through the orchestrator into disposable PostgreSQL `scanova_test`, and retrieves **the exact same findings** from `handlers.Handler.ListFindings` backed by `store.NewPostgres`.
- Verifies pagination, CVE/misconfiguration counts, scanner-type and severity filtering, deterministic finding attribution, and denial of cross-owner access (`404`).
- Test invokes the real HTTP handler in-process, with owner-bound store access. Production token-verification middleware and a separately running server are NOT exercised in this test; existing router security tests are executed separately.
- Temporary Git checkout, test data, and disposable database are removed after the run. No production database or services accessed.

## M5 PHASE 2 FINAL VALIDATION

- Trivy CLI is integrated with the Go container scanner adapter.
- Tested public image `alpine:3.17.1` without executing it.
- Observed 90 normalized CVE findings and 2 image-configuration misconfiguration findings (one HIGH, one LOW) in the integration fixture.
- Verified normalization, severity, deterministic identifiers, and non-duplication in Go tests.
- Tested actual Trivy -> Go adapter -> disposable PostgreSQL persistence and SQL reading, with 92 findings.
- Tested real in-process findings HTTP handler against disposable PostgreSQL, including pagination, severity filters, and cross-owner isolation.
- Production authentication/token middleware was not part of the M5 HTTP end-to-end test; separate router security tests passed.
- PostgreSQL used for live integration tests was disposable and isolated, not production.
- Default unit/regression tests and `go vet` must pass before delivery.

To run M5 integration tests again, use the isolated PostgreSQL test workflow and `-tags=integration`; ordinary `go test ./...` does not execute build-tagged integration tests.
