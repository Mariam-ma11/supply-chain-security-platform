# SCANOVA Scanner Contract v1.0

**Owner:** M1 (Menna) | **Consumers:** M2 Dependency, M3 SBOM, M4 Secrets, M5 Containers, M6 Risk, M7 Workers.

## Interface
`Scanner.Type() ScannerType` and `Scanner.Run(context.Context, Request) (Result, error)`.

The scanner reads files from `workspace_path` prepared by an isolated worker. Do **not** clone untrusted repositories or execute their scripts in the API server. M7 and M1 will define the worker isolation and callback mechanics in M1.4/M1.5.

## Request
Required: `contract_version` ("1.0"), `scan_id`, `project_id`, `scanner_type` and an absolute `workspace_path`. `options` is optional. The path must be authorized and mapped to the isolated workspace by the worker. Validation here **does not** make an arbitrary path safe.

## Result
Required: `contract_version`, `scan_id`, `scanner_type`, `status`, `findings` and `errors`. The statuses are `completed`, `partial`, `failed`. A `failed` status needs an error; an empty `findings` array for a completed scan means no findings, not a failed scan.

- `findings`: severity `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, `UNKNOWN`; category examples `vulnerability`, `secret`, `misconfiguration`.
- `components`: optional array of discovered software components.
- `sbom`: optional CycloneDX JSON artifact metadata; **not** a vulnerability finding. In M1.5 artifacts will be saved by a controlled storage service. `relative_path` must be revalidated to prevent traversal.
- `errors`: machine-readable code and safe user-facing message (no credentials, raw stderr, or sensitive data).
- Never put raw secret values into JSON, logs, evidence, or exceptions. Use `evidence_redacted` only.
- A `partial` result can contain valid findings and errors simultaneously.

## Integration protocol

1. M1 will publish contract changes through PR review and version them on incompatible changes.
2. M2-M5 must provide one valid input and output fixture each and unit tests.
3. M6 consumes normalized `findings`; do not compute risk in the scanners.
4. Final orchestration/queue transport is intentionally deferred to M1.4 and M7; do not build unauthenticated network endpoints per scanner.

See the `*-input.json` and `*-output.json` examples. Only these are illustrative; no real scan was performed to generate them.
