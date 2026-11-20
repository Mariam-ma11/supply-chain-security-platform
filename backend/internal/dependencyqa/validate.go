// Package dependencyqa validates M2.3 processed reports before a final delivery.
// It performs deterministic, offline consistency checks; it does not assert that
// OSV advisories are exploitable, that upgrade versions are safe, or that the
// scanned project is reachable by a vulnerability.
package dependencyqa

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"scanova/backend/internal/dependencyscan"
	"scanova/backend/internal/vulnerabilityprocessing"
	"scanova/backend/pkg/scannercontract"
)

type Result struct {
	Valid                bool     `json:"valid"`
	Processed            int      `json:"processed"`
	Original             int      `json:"original"`
	DuplicatesCollapsed  int      `json:"duplicates_collapsed"`
	WithReportedFix      int      `json:"with_reported_fix"`
	UnknownSeverity      int      `json:"unknown_severity"`
	UnmatchedOrAmbiguous int      `json:"unmatched_or_ambiguous"`
	Warnings             []string `json:"warnings"`
}

// Validate checks that the report is internally consistent. Treat UNKNOWN,
// unmatched and missing fixes as review items, not invented information.
func Validate(r vulnerabilityprocessing.Report) (Result, error) {
	out := Result{Warnings: []string{}, Processed: len(r.Findings), Original: r.Summary.SourceFindings,
		DuplicatesCollapsed: r.Summary.CollapsedDuplicates}
	if r.SchemaVersion != vulnerabilityprocessing.SchemaVersion {
		return out, fmt.Errorf("unexpected report schema %q", r.SchemaVersion)
	}
	if r.SourceSchemaVersion != dependencyscan.SchemaVersion {
		return out, fmt.Errorf("unexpected source schema %q", r.SourceSchemaVersion)
	}
	if r.ScannerStatus != scannercontract.Completed && r.ScannerStatus != scannercontract.Partial {
		return out, fmt.Errorf("invalid scanner status %q", r.ScannerStatus)
	}
	s := r.Summary
	if s.SourceFindings < 0 || s.ProcessedFindings != len(r.Findings) ||
		s.SourceFindings < s.ProcessedFindings ||
		s.CollapsedDuplicates != s.SourceFindings-s.ProcessedFindings {
		return out, errors.New("source/processed/deduplicated counts inconsistent")
	}
	inv := r.InventorySummary
	if inv.TotalDependencies < 0 || inv.DirectDependencies < 0 || inv.TransitiveDependencies < 0 || inv.UnknownDependencies < 0 ||
		inv.TotalDependencies != inv.DirectDependencies+inv.TransitiveDependencies+inv.UnknownDependencies {
		return out, errors.New("inventory counts inconsistent")
	}
	if s.MetadataFetched < 0 || s.MetadataUnavailable < 0 || s.WithReportedFix < 0 {
		return out, errors.New("negative summary counters")
	}
	actualSeverity := make(map[string]int)
	actualPriority := make(map[string]int)
	seen := make(map[string]bool)
	for i, f := range r.Findings {
		if f.ID == "" || seen[f.ID] {
			return out, fmt.Errorf("finding %d has empty or duplicate stable ID", i)
		}
		seen[f.ID] = true
		if !f.Severity.Valid() || f.Priority != priorityFor(f.Severity) {
			return out, fmt.Errorf("finding %d severity/priority disagree", i)
		}
		if f.MatchStatus != dependencyscan.Matched && f.MatchStatus != dependencyscan.Unmatched && f.MatchStatus != dependencyscan.Ambiguous {
			return out, fmt.Errorf("finding %d has invalid match_status", i)
		}
		if f.MatchStatus != dependencyscan.Matched {
			out.UnmatchedOrAmbiguous++
		}
		if f.Severity == scannercontract.Unknown {
			out.UnknownSeverity++
		}
		actualSeverity[string(f.Severity)]++
		actualPriority[f.Priority]++
		if len(f.FixedVersions) > 0 {
			out.WithReportedFix++
			if strings.TrimSpace(f.FixEvidence) == "" {
				return out, fmt.Errorf("finding %d has fixed versions without provenance", i)
			}
		}
		if f.FixedVersion != "" {
			found := false
			for _, version := range f.FixedVersions {
				if version == f.FixedVersion {
					found = true
				}
			}
			if !found {
				return out, fmt.Errorf("finding %d primary fix absent from reported fixes", i)
			}
		}
		// Multiple possible fixed events do not identify one recommended upgrade.
		if len(f.FixedVersions) > 1 && f.FixedVersion != "" {
			return out, fmt.Errorf("finding %d has an unsupported single fix choice", i)
		}
		if f.PrimaryAdvisoryID != "" {
			exists := false
			for _, id := range f.AdvisoryIDs {
				if id == f.PrimaryAdvisoryID {
					exists = true
				}
			}
			if len(f.AdvisoryIDs) > 0 && !exists {
				return out, fmt.Errorf("finding %d primary advisory missing from aliases", i)
			}
		}
		if len(f.SourceFindingIDs) == 0 {
			return out, fmt.Errorf("finding %d has no source traceability", i)
		}
	}
	if out.WithReportedFix != s.WithReportedFix {
		return out, errors.New("reported-fix count inconsistent")
	}
	if !sameCounts(actualSeverity, s.SeverityCounts) || !sameCounts(actualPriority, s.PriorityCounts) {
		return out, errors.New("severity/priority summary disagrees with findings")
	}
	if r.ScannerStatus == scannercontract.Partial {
		out.Warnings = append(out.Warnings, "OSV partial result: findings may be incomplete")
	}
	if out.UnknownSeverity > 0 {
		out.Warnings = append(out.Warnings, fmt.Sprintf("%d UNKNOWN severities require review", out.UnknownSeverity))
	}
	if out.UnmatchedOrAmbiguous > 0 {
		out.Warnings = append(out.Warnings, fmt.Sprintf("%d unmatched or ambiguous findings require review", out.UnmatchedOrAmbiguous))
	}
	if out.WithReportedFix > 0 {
		out.Warnings = append(out.Warnings, "OSV fixed events are reported endpoints, not independently verified upgrade recommendations")
	}
	if s.MetadataUnavailable > 0 {
		out.Warnings = append(out.Warnings, fmt.Sprintf("%d advisory metadata lookups unavailable", s.MetadataUnavailable))
	}
	sort.Strings(out.Warnings)
	out.Valid = true
	return out, nil
}

func sameCounts(actual, reported map[string]int) bool {
	for key, count := range actual {
		if reported[key] != count {
			return false
		}
	}
	for key, count := range reported {
		if count < 0 || actual[key] != count {
			return false
		}
	}
	return true
}
func priorityFor(s scannercontract.Severity) string {
	switch s {
	case scannercontract.Critical:
		return "P1"
	case scannercontract.High:
		return "P2"
	case scannercontract.Medium:
		return "P3"
	case scannercontract.Low:
		return "P4"
	case scannercontract.Info:
		return "P5"
	default:
		return "REVIEW"
	}
}
