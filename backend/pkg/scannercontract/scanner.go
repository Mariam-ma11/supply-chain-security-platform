package scannercontract

import "context"

// Scanner is implemented by M2-M5. The orchestrator (M1.4) will call Run.
// Implementations must treat WorkspacePath as an already-prepared isolated workspace.
type Scanner interface {
	Type() ScannerType
	Run(ctx context.Context, request Request) (Result, error)
}

const ContractVersion = "1.0"
