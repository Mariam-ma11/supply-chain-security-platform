# DEPSCOPE — M4 Secret Detection | Phase 2

## Task 1: Gitleaks Integration

**Scope:** Integrate the existing Go scanner adapter with the Gitleaks CLI and verify the real executable on an isolated, clean workspace.

- Existing adapter: `internal/scanners/adapters.go` (`scannercontract.Secret`).
- Existing runner: `OSRunner`, calling the Gitleaks CLI without a shell.
- Existing command: `gitleaks dir`, producing a private temporary JSON report.
- Added test: `internal/scanners/m4_gitleaks_cli_integration_test.go`.
- Existing privacy/normalization test: `TestGitleaksRawSecretNeverPersists`.

### Reproduce

```sh
gitleaks version
go test ./internal/scanners -run 'TestM4RealGitleaksCLIIntegration|TestGitleaksRawSecretNeverPersists' -v -count=1
```

### Remaining Phase 2 tasks

2. Secret Detection Engine — controlled positive/negative detection cases.
3. Results Parsing & Normalization.
4. Secret Redaction & Security.
5. Backend & Database Integration.
6. Unit, Integration & Real-World Testing and delivery.

**Note:** The CLI integration test skips when Gitleaks is unavailable on a CI runner. It must pass (not skip) in an environment with Gitleaks installed. No real credentials are used in fixtures.

## Task 2: Secret Detection Engine

- Verified Gitleaks **default rules** through the existing Go adapter, using two **synthetic, runtime-generated** GitHub-style token shapes in isolated `.env` and YAML test files.
- Added a negative clean-directory test to check that a benign configuration produces no findings.
- Verified that the normalized scanner result does not contain the synthetic secret values.
- Test fixture secrets are stored only in test-created temporary directories and not committed as complete values.

Run locally (Gitleaks required):

```sh
go test ./internal/scanners -run '^TestM4DetectionEngine' -v -count=1
```

**Note:** Gitleaks `dir` scans current workspace files; it is not Git-history scanning. Detailed result normalization and storage verification belong to Tasks 3–6.

## Task 3 — Results Parsing & Normalization
- Verified Gitleaks reports map to DEPSCOPE finding IDs, titles, categories, severity, file paths and line numbers.
- Verified raw matched values, synthetic secrets and source lines are absent from the normalized output.
- Verified multiple findings remain distinct; empty reports are valid and malformed JSON is rejected.
- Portable Go regression tests: `m4_results_normalization_test.go`.

## Task 4 — Secret Redaction & Security
- Verified the normalized scanner result does not contain raw synthetic Secrets, Matches, or source Line values.
- Verified raw Gitleaks reports and their private temporary directories are removed after successful scans.
- Verified scanner failures neither echo sensitive CLI diagnostics nor retain raw reports.
- Added portable regression tests in `internal/scanners/m4_redaction_security_test.go`.
- These tests use synthetic credentials only; no real API keys or tokens are stored.

## Task 5 — Backend & Database Integration

- Existing orchestrator persistence maps normalized Secret findings to database records and forces `EvidenceRedacted` to `[REDACTED]`.
- The authenticated findings API is wired to the PostgreSQL findings reader.
- Added a Go contract integration test for normalized results, safe JSON serialization, and temporary report cleanup.
- Existing persistence and API tests were run. Live insertion and retrieval of a synthetic Secret finding in PostgreSQL is not proven by the contract test alone; run a database-backed test when database credentials are available.

## M4 DATABASE VERIFICATION STATUS

- Gitleaks integration and secret redaction tests passed.
- Backend finding normalization and contract validation passed.
- Existing PostgreSQL persistence and findings API code reviewed.
- A live synthetic secret finding has not yet been verified
  through PostgreSQL and the API.
- This remains a verification limitation, not a completed test.
