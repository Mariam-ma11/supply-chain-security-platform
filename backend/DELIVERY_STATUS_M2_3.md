# M2.3 — Vulnerability Processing & Prioritization

Owner: M2 (Logina). Project: DEPSCOPE. Backend: Go.

Implemented:
- Read M2.2 JSON without repeating OSV scans or touching the API/DB.
- Normalize advisory IDs, CVE/GHSA/GO aliases with package-version-scoped deduplication.
- Use scanner severity and optional OSV package-specific severity metadata; mark unknown rather than invent scores.
- Report `SEMVER`/`ECOSYSTEM` fixed-range endpoints for exact packages; exclude Git commits, avoid claiming verified upgrade recommendations.
- Prioritize P1-P5 / REVIEW and produce deterministic JSON summary and findings.
- Offline operation, bounded public-ID online metadata lookups, private output file with no overwrites.
- Automated tests for key security and processing behaviors.

Status: Implementation completed; new package tests passed in build environment. Full backend tests and live online OSV enrichment **require the user's Mac and tools**.

M2.4, not M2.3, will connect processed output into backend persistence.

Instructions: `docs/dependency/m2-3-vulnerability-processing.md`.
