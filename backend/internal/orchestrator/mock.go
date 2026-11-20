package orchestrator

import (
	"context"
	"scanova/backend/pkg/scannercontract"
	"time"
)

type MockScanner struct{ kind scannercontract.ScannerType }

func NewMockScanner(kind scannercontract.ScannerType) scannercontract.Scanner {
	return &MockScanner{kind: kind}
}
func (m *MockScanner) Type() scannercontract.ScannerType { return m.kind }
func (m *MockScanner) Run(ctx context.Context, req scannercontract.Request) (scannercontract.Result, error) {
	if err := req.Validate(); err != nil {
		return scannercontract.Result{}, err
	}
	select {
	case <-ctx.Done():
		return scannercontract.Result{}, ctx.Err()
	case <-time.After(120 * time.Millisecond):
	}
	return scannercontract.Result{
		ContractVersion: scannercontract.ContractVersion,
		ScanID:          req.ScanID,
		ScannerType:     m.kind,
		Status:          scannercontract.Completed,
		Findings:        []scannercontract.Finding{},
		Errors:          []scannercontract.ScanError{},
	}, nil
}
