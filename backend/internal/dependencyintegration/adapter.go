// Package dependencyintegration wires M2.1, M2.2 and M2.3 into M1's
// real-scanner worker pool. It invokes the underlying OSV scanner exactly once.
package dependencyintegration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"scanova/backend/internal/dependencyscan"
	"scanova/backend/internal/vulnerabilityprocessing"
	"scanova/backend/pkg/scannercontract"
)

// Adapter transparently implements the existing scanner contract, while
// attaching the full M2.3 report for transactional persistence.
type Adapter struct {
	base      scannercontract.Scanner
	processor vulnerabilityprocessing.Processor
}

func New(base scannercontract.Scanner, provider vulnerabilityprocessing.Provider) (*Adapter, error) {
	if base == nil || base.Type() != scannercontract.Dependency {
		return nil, errors.New("dependency scanner required")
	}
	return &Adapter{base: base, processor: vulnerabilityprocessing.Processor{Provider: provider}}, nil
}
func (a *Adapter) Type() scannercontract.ScannerType { return scannercontract.Dependency }

// Run is read-only with respect to the scanned workspace. A temporary scanner
// snapshot is used to reuse M2.2's matching code, NOT to rerun OSV.
func (a *Adapter) Run(ctx context.Context, req scannercontract.Request) (scannercontract.Result, error) {
	if a == nil || a.base == nil || req.ScannerType != scannercontract.Dependency {
		return scannercontract.Result{}, errors.New("invalid dependency integration request")
	}
	if err := req.Validate(); err != nil {
		return scannercontract.Result{}, err
	}
	original, err := a.base.Run(ctx, req)
	if err != nil {
		return scannercontract.Result{}, err
	}
	if err = original.Validate(); err != nil {
		return scannercontract.Result{}, fmt.Errorf("OSV result: %w", err)
	}
	if original.ScanID != req.ScanID || original.ScannerType != scannercontract.Dependency {
		return scannercontract.Result{}, errors.New("OSV result mismatch")
	}
	if original.Status == scannercontract.Failed {
		return original, nil
	}

	engine, err := dependencyscan.New(snapshot{result: original})
	if err != nil {
		return scannercontract.Result{}, err
	}
	matched, err := engine.Run(ctx, req.WorkspacePath)
	if err != nil {
		return scannercontract.Result{}, fmt.Errorf("M2.2 matching: %w", err)
	}
	processed, err := a.processor.Process(ctx, matched)
	if err != nil {
		return scannercontract.Result{}, fmt.Errorf("M2.3 processing: %w", err)
	}
	report, err := json.Marshal(processed)
	if err != nil {
		return scannercontract.Result{}, err
	}

	// Use the deduplicated advisories for the existing findings API. All rich
	// provenance, alias, relationship and fix caveats remain in the report.
	normalized := make([]scannercontract.Finding, 0, len(processed.Findings))
	for _, f := range processed.Findings {
		name := f.PackageName
		if name == "" {
			name = "unknown package"
		}
		title := "Vulnerable dependency: " + name
		if f.PrimaryAdvisoryID != "" {
			title += " (" + f.PrimaryAdvisoryID + ")"
		}
		normalized = append(normalized, scannercontract.Finding{
			ID: f.ID, Title: title, Severity: f.Severity, Category: "dependency",
			PackageName: f.PackageName, InstalledVersion: f.InstalledVersion,
			FixedVersion: f.FixedVersion, VulnerabilityID: f.PrimaryAdvisoryID,
		})
	}
	original.Findings = normalized
	original.DependencyAnalysis = report
	if err = original.Validate(); err != nil {
		return scannercontract.Result{}, fmt.Errorf("normalized result: %w", err)
	}
	return original, nil
}

// snapshot hands the single OSV execution's results to the unchanged M2.2
// engine. M2.2 chooses its own temporary request ID; it never hits OSV again.
type snapshot struct{ result scannercontract.Result }

func (snapshot) Type() scannercontract.ScannerType { return scannercontract.Dependency }
func (s snapshot) Run(ctx context.Context, req scannercontract.Request) (scannercontract.Result, error) {
	if err := ctx.Err(); err != nil {
		return scannercontract.Result{}, err
	}
	if req.ScannerType != scannercontract.Dependency {
		return scannercontract.Result{}, errors.New("unexpected scanner type")
	}
	res := s.result
	res.ScanID = req.ScanID
	return res, nil
}
