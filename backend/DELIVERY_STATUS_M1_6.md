# DEPSCOPE — M1.6 Delivery Status

**Member:** M1 (Menna)  
**Task:** Security, Testing & Final Demo

## Implementation included

- Local-only bearer token middleware for demo REST APIs; constant-time comparison.
- Real scanner mode now requires explicit token and keeps production closed.
- HTTP security headers and response caching protections.
- Small in-process request rate limiter + 429 responses.
- Maximum request header size.
- Security/unit tests for auth, rate limiting, headers and config; route tests.
- Local demo script for the real/mock scheduler, findings and SBOM.
- GitHub Actions pipeline for formatting, unit/race tests, vet and build.
- Written threat model, security limits, demo procedure and acceptance criteria.

## Still requires verification

- Full Go suite on the user's local repository (`go.sum` is not bundled).
- End-to-end real scan with four installed tools and PostgreSQL (especially Trivy).
- Pull request review, CI success and merge.

## Intentionally not claimed

- Production readiness, untrusted repository sandboxing or true multi-user auth.
- Frontend, risk-engine implementation, deployment or scanners owned by other members.
