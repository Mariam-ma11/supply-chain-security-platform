// Package dependencyscan joins M2.1's manifest inventory with the M1.5 OSV
// adapter to build a traceable, read-only dependency vulnerability report.
package dependencyscan

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"scanova/backend/internal/dependencyinventory"
	"scanova/backend/pkg/scannercontract"
)

const SchemaVersion = "m2.2-v1"

type MatchStatus string

const (
	Matched   MatchStatus = "matched"
	Unmatched MatchStatus = "unmatched"
	Ambiguous MatchStatus = "ambiguous"
)

type EnrichedFinding struct {
	Finding      scannercontract.Finding `json:"finding"`
	MatchStatus  MatchStatus             `json:"match_status"`
	Relationship string                  `json:"relationship"`
	Manifest     string                  `json:"manifest,omitempty"`
	Ecosystem    string                  `json:"ecosystem,omitempty"`
	Reason       string                  `json:"reason,omitempty"`
}
type Summary struct {
	TotalDependencies      int `json:"total_dependencies"`
	DirectDependencies     int `json:"direct_dependencies"`
	TransitiveDependencies int `json:"transitive_dependencies"`
	UnknownDependencies    int `json:"unknown_dependencies"`
	TotalFindings          int `json:"total_findings"`
	MatchedFindings        int `json:"matched_findings"`
	UnmatchedFindings      int `json:"unmatched_findings"`
	AmbiguousFindings      int `json:"ambiguous_findings"`
}
type Report struct {
	SchemaVersion string                     `json:"schema_version"`
	Scanner       string                     `json:"scanner"`
	ScannerStatus scannercontract.Status     `json:"scanner_status"`
	Summary       Summary                    `json:"summary"`
	Inventory     dependencyinventory.Report `json:"inventory"`
	Findings      []EnrichedFinding          `json:"findings"`
	Warnings      []string                   `json:"warnings"`
}
type Engine struct{ scanner scannercontract.Scanner }

func New(scanner scannercontract.Scanner) (*Engine, error) {
	if scanner == nil || scanner.Type() != scannercontract.Dependency {
		return nil, errors.New("M2.2 requires a dependency scanner")
	}
	return &Engine{scanner: scanner}, nil
}

// Run accepts a trusted local workspace and does not clone code or write a DB.
// OSV's package version is compared to M2.1's inventory version, not guessed.
func (e *Engine) Run(ctx context.Context, workspace string) (Report, error) {
	if e == nil || e.scanner == nil {
		return Report{}, errors.New("scanner not configured")
	}
	inv, err := dependencyinventory.Analyze(workspace)
	if err != nil {
		return Report{}, fmt.Errorf("inventory failed: %w", err)
	}
	if len(inv.Manifests) == 0 {
		return Report{}, errors.New("no supported manifests: cannot claim clean scan")
	}
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	req := scannercontract.Request{ContractVersion: scannercontract.ContractVersion, ScanID: "m2-2-local-readonly", ProjectID: "m2-2-local", ScannerType: scannercontract.Dependency, WorkspacePath: workspace}
	res, err := e.scanner.Run(ctx, req)
	if err != nil {
		return Report{}, fmt.Errorf("OSV scan failed: %w", err)
	}
	if err := res.Validate(); err != nil {
		return Report{}, fmt.Errorf("invalid scanner result: %w", err)
	}
	if res.ScanID != req.ScanID || res.ScannerType != req.ScannerType {
		return Report{}, errors.New("scanner result is for a different scan")
	}
	if res.Status == scannercontract.Failed {
		return Report{}, errors.New("OSV scanner returned failed status")
	}
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	rep := Report{SchemaVersion: SchemaVersion, Scanner: "osv-scanner", ScannerStatus: res.Status,
		Inventory: inv, Warnings: append([]string{}, inv.Warnings...), Findings: []EnrichedFinding{},
		Summary: Summary{TotalDependencies: inv.Summary.Total, DirectDependencies: inv.Summary.Direct, TransitiveDependencies: inv.Summary.Transitive, UnknownDependencies: inv.Summary.Unknown}}
	if res.Status == scannercontract.Partial {
		rep.Warnings = append(rep.Warnings, "OSV returned partial results; scan may be incomplete")
	}
	byName := map[string][]dependencyinventory.Dependency{}
	for _, d := range inv.Dependencies {
		byName[d.Name] = append(byName[d.Name], d)
	}
	for _, f := range res.Findings {
		item := EnrichedFinding{Finding: f, MatchStatus: Unmatched, Relationship: "unknown"}
		if f.PackageName == "" || f.InstalledVersion == "" {
			item.Reason = "OSV missing exact package name/version"
		} else {
			candidates := []dependencyinventory.Dependency{}
			for _, d := range byName[f.PackageName] {
				if versionEqual(d.Ecosystem, d.Version, f.InstalledVersion) {
					candidates = append(candidates, d)
				}
			}
			switch len(candidates) {
			case 0:
				item.Reason = "exact package/version not found in supported manifests"
			case 1:
				item.MatchStatus = Matched
				item.Relationship = candidates[0].Relationship
				item.Manifest = candidates[0].Manifest
				item.Ecosystem = candidates[0].Ecosystem
			default:
				item.MatchStatus = Ambiguous
				item.Reason = "package/version occurs in multiple manifests; relationship not inferred"
			}
		}
		rep.Findings = append(rep.Findings, item)
		switch item.MatchStatus {
		case Matched:
			rep.Summary.MatchedFindings++
		case Unmatched:
			rep.Summary.UnmatchedFindings++
		case Ambiguous:
			rep.Summary.AmbiguousFindings++
		}
	}
	rep.Summary.TotalFindings = len(rep.Findings)
	sort.Slice(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i].Finding, rep.Findings[j].Finding
		return strings.Join([]string{a.PackageName, a.InstalledVersion, a.VulnerabilityID, a.ID}, "\x00") < strings.Join([]string{b.PackageName, b.InstalledVersion, b.VulnerabilityID, b.ID}, "\x00")
	})
	if rep.Summary.UnmatchedFindings > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d unmatched OSV findings kept for review", rep.Summary.UnmatchedFindings))
	}
	if rep.Summary.AmbiguousFindings > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d ambiguous OSV findings not assigned a guessed relationship", rep.Summary.AmbiguousFindings))
	}
	sort.Strings(rep.Warnings)
	return rep, nil
}
func versionEqual(ecosystem, inventoryVersion, osvVersion string) bool {
	if ecosystem == "go" {
		return strings.TrimPrefix(inventoryVersion, "v") == strings.TrimPrefix(osvVersion, "v")
	}
	return inventoryVersion == osvVersion
}
