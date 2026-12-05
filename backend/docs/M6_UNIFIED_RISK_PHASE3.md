# DEPSCOPE M6 — Phase 3

1. Integrate M6 Phase 2 with the M1/M2/M3 baseline; retain the existing scanner contract and package review API.
2. Opt-in automatic heuristic package review after verified SBOM storage, in the same database transaction. Use versioned matching PURLs, exclude non-package rows, deduplicate inventory. Use operator-supplied trusted Go names (optional); no remote metadata, download, or code execution. Empty inventory remains unavailable, not safe.
3. Add owner-scoped `GET /api/v1/scans/:scan_id/unified-risk`: existing M1 scan risk, per-scanner/severity counts, separate package heuristic coverage and max score. Never average two different score types or convert missing evidence to zero.
4. Validate the existing persisted package risks API and the new protected API against a fresh real scan. Migration from Phase 2 must already exist locally (`scan_package_risks`); do not reset or change DB automatically. This uses local demo authentication, not production authentication. Existing phase 2 cross-owner tests remain relevant.
5. Generate a private local HTML review; publish only after live verification. No production frontend change. M4/M5 Phase 3 merges are optional explicitly supplied refs, and final team integration is separate.

Enable `DEPSCOPE_M6_INTEGRATION_ENABLED=true` on the server. Optional `DEPSCOPE_M6_TRUSTED_GO` is a comma-separated operator-approved list of Go module names; not proof of trust or registry provenance. No external registry reputation or lifecycle metadata is collected, so packages may be unassessed. A name-similarity score is not proof of malware. The new API does not overwrite M1 score or append artificial findings. If persistence fails, the SBOM transaction fails rather than falsely marking review successful.
