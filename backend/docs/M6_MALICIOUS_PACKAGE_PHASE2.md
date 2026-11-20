# DEPSCOPE | M6 — Malicious Package & Risk Engine

## Phase 2 — Task 1: Malicious Package Detection Engine

**Implementation:** `backend/internal/maliciouspackage` (Go standard library only).

**Inputs:** Dependencies from a trusted inventory: ecosystem, package name,
version, optional **source registry**; trusted package names, internal-only
names, and approved registry URLs are all operator/project-supplied policy.

**Detectors:**
1. **Typosquatting candidate:** one insertion/deletion/substitution or adjacent
   character transposition away from a configured trusted package within the
   *same ecosystem*. Ignore very short names; canonicalize PyPI aliases.
2. **Dependency confusion candidate:** a configured internal-only dependency
   explicitly resolves from a source registry outside its ecosystem's approved
   scheme/host/path prefix. Hostname suffix and path lookalikes are rejected.

**Output:** Stable SHA-256 finding ID, rule, source package, matched trusted
name (where applicable), reason, `needs_review` status. Results are
sorted and deduplicated. These are **suspicion signals**, not proof that a
package contains malware. A clean result is NOT an assurance of safety.

**Safety:** No packages are downloaded, installed or executed; no network
requests; no use of public registry names as an implicit allowlist. A
misconfigured internal-registry policy and invalid package metadata error out.

**Verification:** `go test ./internal/maliciouspackage -v -count=1` plus full
backend regression (`go test ./... -count=1`) and `go vet ./...`.

**Later scope:** Task 2 adds reputation/metadata/behavior indicators; Task 3
computes risk scores; Task 4 prioritizes findings; Task 5 integrates scanner,
PostgreSQL and API; Task 6 final acceptance and GitHub delivery.

**Task 1 is a locally-tested detection foundation.** This task does not yet
consume production scan results or persist findings: that is Task 5.

## Phase 2 — Task 2: Suspicious Package Analysis

**Implementation:** `backend/internal/maliciouspackage/analysis.go` and
`analysis_test.go` (Go standard library only).

- Combines Task 1 typosquatting / dependency-confusion review candidates with
  separately obtained **trusted** registry or scanner metadata. The caller is
  responsible for authenticating that metadata; a source label alone is not proof.
- Checks three *review indicators*: explicitly unverified provenance; recent
  publication (up to seven days) together with fewer than 100 observed downloads
  in the last 30 days; and an install hook containing a remote HTTP(S)
  download-to-shell pattern such as `curl ... | sh` or `wget ... | bash`.
- Does **not** execute install hooks, download packages, access registries, or
  expose raw install scripts in output. Validates sources, timestamps, and
  metadata; handles unknown metadata separately from a clean assessment.
- Produces deterministic, deduplicated, sorted package analyses and stable
  SHA-256 signal fingerprints. Candidates mean `needs_review`, NOT confirmed
  malware. Detection is heuristic and no numeric risk score is produced yet.
- **Important limitation:** no production registry reputation feed is connected
  yet. Task 2 accepts independently supplied evidence; Task 5 will integrate it
  into the DEPSCOPE scanner/backend pipeline, and Task 3 assigns risk scores.

**Verification:** `go test ./internal/maliciouspackage -v -count=1`,
`go test ./... -count=1`, and `go vet ./...`.

## Phase 2 — Task 3: Risk Scoring Algorithm

**Go implementation:** `internal/maliciouspackage/risk.go` plus `risk_test.go`.

- `ScoreRisk` composes the validated Task 1 `Detect` and Task 2 `Analyze` functions. The function is offline: it neither downloads nor runs a package.
- Transparent, fixed weights for **review indicators**, not proof of malware: dependency confusion **45**, typosquatting **25**, remote install/download-to-shell **35**, unverified provenance **20**, recent publication + low adoption **10**.
- A rule contributes **at most once per package** and the total is **capped at 100**. Output has a stable SHA-256 assessment ID, a scoring version (`m6-heuristic-v1`), a `score` and an ordered list of individual rule contributions/explanations.
- When no detection signal is found **and** metadata is absent, `score` is `null` with `unassessed` status, **not a misleading zero**. A score of zero means supplied metadata was examined but no covered indicator was observed; it does **not** prove the dependency is safe.
- When there are indicators but supplemental metadata is absent, a partial numeric score is accompanied by `partial_evidence`.
- **No arbitrary package code execution, network access, malware verdict, CVSS claim, or untrusted script content in score output.** Upstream integrations must authenticate evidence; a caller-supplied `trusted_registry`/`trusted_scanner` label is not itself authentication.
- Numerical scoring is a heuristic for triage. **Severity bands and prioritized ordering belong to Task 4**; scanner/database/API wiring and externally obtained metadata belong to Task 5.

**Acceptance:** `go test ./internal/maliciouspackage -run '^TestM6Task3' -v -count=1`, `go test ./... -count=1`, `go vet ./...`.

## Phase 2 — Task 4: Risk Classification & Prioritization

**Go implementation:** `internal/maliciouspackage/prioritization.go` with unit tests in `prioritization_test.go`.

- `PrioritizePackages` executes validated Tasks 1–4 offline: detection, metadata analysis, bounded scoring, risk classification and a deterministic investigation queue.
- **Risk bands** (internal triage heuristics, not CVSS/malware proof): **CRITICAL** 80–100 (P0), **HIGH** 60–79 (P1), **MEDIUM** 30–59 (P2), **LOW** 1–29 (P3), **NO_INDICATORS_OBSERVED** 0 (P4).
- **Missing evidence is not low risk:** nullable/unassessed score maps to `UNASSESSED`/P2 for metadata collection. A provisional partial score keeps its numeric band but receives at least P2 evidence-review priority. A scored 0 only means no signal appeared in the covered checks, *not* that a package is safe.
- **Deterministic order:** higher priority first, then higher numeric score, then stable canonical package identity. Duplicate risk assessment IDs and inconsistent/tampered score weights are rejected; duplicate inventory entries are deduplicated upstream.
- The API includes factor explanations inherited from Task 3 and a fixed recommended follow-up action; raw install script bodies and credentials are never copied into the output.
- The ranking is a triage aid only. A suspicious indicator is *not* proof of maliciousness and fixed weights do not represent calibrated probabilities.
- **Task 5 remains:** authenticate and map real dependency inventory/evidence into the module, then persist risk assessments in PostgreSQL and expose them through the protected Go API. This task intentionally does **not** claim to have integrated upstream scanners or databases.

**Acceptance:** `go test ./internal/maliciouspackage -run '^TestM6Task4' -v -count=1`, `go test ./... -count=1`, `go vet ./...`.

## Phase 2 — Task 5: Backend, PostgreSQL & HTTP API Integration

- Added `scan_package_risks` with a reversible Go migration: per-scan, per-package risk records, nullable score, factors/explanations (JSONB), priority, and evidence status.
- Added `maliciouspackage.ProcessScan` to read **trusted persisted component inventory**, score and prioritize it using M6 Tasks 1–4, and atomically replace assessments on a scan-scoped basis.
- Bound write/read operations to the owning project user and denied cross-owner access. Registered `GET /api/v1/scans/:scan_id/package-risks` within the existing authenticated API route group.
- Real disposable PostgreSQL integration verifies persisted risk scores, explicit `null` for unknown metadata, idempotent reprocessing, HTTP pagination and owner isolation. The test invokes the HTTP handler in-process; token middleware remains covered by separate router tests.
- **Boundary/limitation:** existing component records do not independently attest to source registries. This adapter therefore leaves registry URLs unknown; it does not fabricate dependency-confusion signals. Callers must pass trusted policy/evidence from verified sources; automatic orchestration/metadata ingestion is a separate integration step.
- No external packages are installed or executed, no production DB is accessed. Numeric scores are explainable review heuristics, not malware confirmations.

## M6 PHASE 2 FINAL VALIDATION

- Tasks 1–4 implemented as a standalone Go malicious-package **triage** engine:
  typosquatting and configured internal-registry mismatch indicators; trusted
  metadata/provenance and install-script indicators; bounded, explainable risk
  scoring; deterministic severity and review-priority classification.
- Scores are heuristic triage signals, **not** verified malware determinations or
  calibrated probabilities. Unknown evidence is marked `unassessed`, not safe.
- Task 5 added reversible PostgreSQL migrations and `ProcessScan` to evaluate
  trusted, already-persisted component inventory; stored assessments are replaced
  transactionally and read through an owner-bound HTTP endpoint:
  `GET /api/v1/scans/:scan_id/package-risks`.
- Real disposable PostgreSQL + in-process HTTP handler integration passed with
  two inventory components, pagination and cross-owner read/write denial.
  Existing router tests cover token middleware separately; the M6 integration
  test itself does **not** exercise a production-issued authentication token.
- The M6 end-to-end test requires `-tags=integration` and a disposable database
  named `scanova_test`; normal `go test ./...` does not execute tagged tests.
- **Not implemented in this delivery:** an automatic M6 trigger after every
  dependency scan, verified ingestion of external registry/reputation evidence,
  or a claim that a specific package is confirmed malicious. Calling `ProcessScan`
  currently requires a trusted orchestrator/caller and supplied policy/evidence.
- Full Go regression and `go vet` were run before GitHub delivery.
