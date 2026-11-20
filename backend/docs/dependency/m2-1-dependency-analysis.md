# DEPSCOPE — M2.1 Dependency Analysis

**Owner:** M2 (Logina)  
**Phase:** 2 · Task 1 of 5  
**Language:** Go 1.23+  
**Status:** ready for local verification and team review

## Purpose

Generate an auditable **dependency inventory** before vulnerability analysis. This
is M2's ownership, separate from M1's pre-existing OSV adapter. M2.1 performs
**static, read-only discovery**: it does not run `npm install`, `go list`, build
commands, dependency scripts, OSV-Scanner, or external network requests.

### Supported inputs (v1)

| Source | What M2.1 reports | Direct/transitive basis |
|---|---|---|
| `go.mod` (Go modules) | `require` module names + declared versions | `// indirect` is classified as transitive; unmarked requires as direct |
| `package-lock.json` v2/v3 (npm) | resolved package names/versions and install paths | Root package's dependency declarations and top-level lockfile placement |
| `npm-shrinkwrap.json` v2/v3 (npm) | same as above, preferred over package-lock in the same folder | same as above |

The inventory recurses across monorepos and skips `.git`, `node_modules`,
`vendor`, `.venv`, `venv`, `dist`, `build`, `.next`, `.tox`, `.yarn`,
and `__pycache__`.

### Limitations — do not overstate

- `go.sum` holds version/checksum evidence, **not** an exact resolved graph.
- `go.mod // indirect` is the Go manifest's declared indirectness, which does
  not prove an actual import chain or runtime reachability. A module `replace`
  may change the effective version, so the program emits a warning.
- npm classification is based on root declared dependencies and package-lock
  install paths. A nested second version of a directly declared package is
  classified transitive. Workspace package boundaries can require further
  analysis. Missing root metadata is classified **unknown**, not guessed.
- Yarn, pnpm, Python lockfiles, npm v1 and loose `package.json` files are
  **not** supported yet. Support can be added in later tasks.
- This is not a vulnerability scan or an advisory severity / fix-version
  engine: those belong to **M2.2/M2.3**.
- `total` is the count of inventory entries. Multiple npm install paths for
  one package may count separately; it is not a count of unique CVEs.

## How to run (on the Mac)

From the cloned repository root:

```bash
cd ~/Downloads/supply-chain-security-platform/backend

go test ./internal/dependencyinventory ./cmd/dependency-inventory

go run ./cmd/dependency-inventory \
  --workspace "$HOME/Downloads/supply-chain-security-platform" \
  > "$HOME/Downloads/depscope-m2-1-inventory.json"

python3 -m json.tool "$HOME/Downloads/depscope-m2-1-inventory.json" | head -65
```

The JSON contains `schema_version`, `summary`, `manifests`, `dependencies`,
`warnings`. Each dependency includes `ecosystem`, `name`, `version`,
`relationship` (`direct` / `transitive` / `unknown`), `manifest`, `source`,
`evidence`, and (where relevant) `install_path`.

No PostgreSQL tables or DB migrations change in M2.1. There is no new HTTP
endpoint; the CLI is **operator-run on a trusted checkout only**.

### Handoff to M2.2

- Feed inventory entries to a Go OSV integration wrapper, preserving the
  ecosystem + module name + version and manifest provenance.
- Deduplicate npm aliases and multiple install paths carefully **without
  discarding provenance**.
- Confirm actual resolved Go module versions before producing OSV queries when
  `replace` directives or complex multi-module workspaces are involved.
- Ensure findings can be joined to `scan_id` and `scanner_type=dependency` via
  M1's existing scanner contract, rather than editing the M1 orchestrator.

## Acceptance checklist

- [ ] `go test ./internal/dependencyinventory ./cmd/dependency-inventory` passes.
- [ ] CLI reads an approved local Go repository and outputs valid JSON.
- [ ] Correct direct / indirect cases appear for `go.mod`.
- [ ] npm v2/v3 fixture covers direct, nested transitive, scoped names.
- [ ] Unknown root lockfile metadata is not falsely called direct.
- [ ] Repeat run emits deterministic JSON.
- [ ] No DB change, secret, network request, arbitrary repo clone or code exec.
- [ ] M2 reviews the PR against actual repo files before merging.
