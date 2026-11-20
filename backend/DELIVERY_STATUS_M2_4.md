# DEPSCOPE — M2.4 Backend Integration

Implemented in Go:
- M2.2 + M2.3 post-processing is now part of M1.4's real dependency task (OSV CLI called once).
- Full normalized dependency report is persistently stored as JSONB via migration 000003, atomically with findings and task status.
- Existing Findings API receives deduplicated, severity-ranked, best-known fixed-version metadata.
- New Bearer-protected, owner-scoped GET `/api/v1/scans/:scan_id/dependency-analysis` returns full aliases, relationships, priorities and fix provenance.
- Opt-in safe rollout, offline/online OSV metadata mode, tests for single invocation, result integrity, and protected route.

Acceptance pending: run the full Go test/build/vet suite, apply migration 000003 and complete a real Scan + DB/API check on the developer Mac, then PR review/merge.
