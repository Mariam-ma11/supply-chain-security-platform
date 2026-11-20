# DEPSCOPE — M3 Phase 2

## Module
SBOM Generator & Dependency Graph

## Implementation
- Go-based scanner integration
- Syft-powered software component discovery
- CycloneDX JSON generation
- Component name, version and PURL extraction
- Automatic direct Go manifest dependency extraction
- Nested go.mod discovery
- Dependency graph enrichment using bom-ref
- Deterministic duplicate PURL handling
- Scan-specific relationship isolation
- Private immutable SBOM artifact storage

## Verification
- Unit tests
- Integration tests
- Workspace isolation tests
- Real Syft scanner validation
- Full Go regression tests
- go vet

## Observed Local Results
- 49 components from real scanner test
- 4 automatically generated direct dependency edges
- CycloneDX 1.7

## Scope and Limitations
- Automatic graph enrichment currently supports direct
  Go manifest relationships.
- Complete transitive package-import relationships are
  not automatically generated.
- Real scanner tests passed locally.
- API and PostgreSQL scanner completion was verified,
  but graph persistence through the latest API binary
  remains unverified because its runtime configuration
  was unavailable.

## Delivery
Go implementation, portable regression tests,
and technical documentation.
