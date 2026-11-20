package dependencyqa

import (
	"strings"
	"testing"

	"scanova/backend/internal/dependencyscan"
	"scanova/backend/internal/vulnerabilityprocessing"
	"scanova/backend/pkg/scannercontract"
)

func validReport() vulnerabilityprocessing.Report {
	return vulnerabilityprocessing.Report{
		SchemaVersion:       vulnerabilityprocessing.SchemaVersion,
		SourceSchemaVersion: dependencyscan.SchemaVersion,
		ScannerStatus:       scannercontract.Completed,
		InventorySummary:    dependencyscan.Summary{TotalDependencies: 3, DirectDependencies: 1, TransitiveDependencies: 2},
		Summary: vulnerabilityprocessing.Summary{
			SourceFindings: 3, ProcessedFindings: 2, CollapsedDuplicates: 1,
			SeverityCounts: map[string]int{"CRITICAL": 1, "UNKNOWN": 1},
			PriorityCounts: map[string]int{"P1": 1, "REVIEW": 1}, WithReportedFix: 1,
		},
		Findings: []vulnerabilityprocessing.ProcessedFinding{
			{ID: "one", PrimaryAdvisoryID: "CVE-2026-0001", AdvisoryIDs: []string{"CVE-2026-0001", "GHSA-sample"}, PackageName: "example/a", InstalledVersion: "1.0", MatchStatus: dependencyscan.Matched, Relationship: "direct", Severity: scannercontract.Critical, Priority: "P1", FixedVersions: []string{"1.2"}, FixedVersion: "1.2", FixEvidence: "OSV fixed event", SourceFindingIDs: []string{"raw-a", "raw-b"}},
			{ID: "two", PrimaryAdvisoryID: "GO-2026-0002", AdvisoryIDs: []string{"GO-2026-0002"}, PackageName: "example/b", InstalledVersion: "2.0", MatchStatus: dependencyscan.Unmatched, Relationship: "unknown", Severity: scannercontract.Unknown, Priority: "REVIEW", FixedVersions: []string{}, SourceFindingIDs: []string{"raw-c"}},
		},
	}
}
func TestReportValidationAndReviewWarnings(t *testing.T) {
	result, err := Validate(validReport())
	if err != nil {
		t.Fatal(err)
	}
	if !result.Valid || result.Original != 3 || result.Processed != 2 || result.DuplicatesCollapsed != 1 || result.WithReportedFix != 1 || result.UnknownSeverity != 1 || result.UnmatchedOrAmbiguous != 1 || len(result.Warnings) != 3 {
		t.Fatalf("unexpected QA %+v", result)
	}
}
func TestRejectsCorruptReports(t *testing.T) {
	cases := map[string]func(*vulnerabilityprocessing.Report){
		"schema":             func(r *vulnerabilityprocessing.Report) { r.SchemaVersion = "wrong" },
		"source_schema":      func(r *vulnerabilityprocessing.Report) { r.SourceSchemaVersion = "wrong" },
		"status":             func(r *vulnerabilityprocessing.Report) { r.ScannerStatus = scannercontract.Failed },
		"source_count":       func(r *vulnerabilityprocessing.Report) { r.Summary.SourceFindings = 1 },
		"duplicates":         func(r *vulnerabilityprocessing.Report) { r.Summary.CollapsedDuplicates = 0 },
		"inventory":          func(r *vulnerabilityprocessing.Report) { r.InventorySummary.TotalDependencies++ },
		"priority":           func(r *vulnerabilityprocessing.Report) { r.Findings[0].Priority = "P4" },
		"severity_count":     func(r *vulnerabilityprocessing.Report) { r.Summary.SeverityCounts["CRITICAL"] = 2 },
		"fix_count":          func(r *vulnerabilityprocessing.Report) { r.Summary.WithReportedFix = 2 },
		"invented_fix":       func(r *vulnerabilityprocessing.Report) { r.Findings[1].FixedVersion = "9.9" },
		"missing_provenance": func(r *vulnerabilityprocessing.Report) { r.Findings[0].FixEvidence = "" },
		"duplicate_id":       func(r *vulnerabilityprocessing.Report) { r.Findings[1].ID = "one" },
		"missing_source":     func(r *vulnerabilityprocessing.Report) { r.Findings[0].SourceFindingIDs = nil },
		"bad_alias":          func(r *vulnerabilityprocessing.Report) { r.Findings[0].PrimaryAdvisoryID = "CVE-2026-9999" },
		"bad_match":          func(r *vulnerabilityprocessing.Report) { r.Findings[0].MatchStatus = "other" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			report := validReport()
			mutate(&report)
			if _, err := Validate(report); err == nil {
				t.Fatal("corruption silently accepted")
			}
		})
	}
}
func TestPartialAndMultipleFixesAreAllowedWhenHonest(t *testing.T) {
	report := validReport()
	report.ScannerStatus = scannercontract.Partial
	report.Findings[0].FixedVersion = ""
	report.Findings[0].FixedVersions = []string{"1.2", "2.0"}
	out, err := Validate(report)
	if err != nil || !out.Valid {
		t.Fatalf("valid partial report rejected: %v", err)
	}
	if !strings.Contains(strings.Join(out.Warnings, "\n"), "partial") {
		t.Fatal("missing partial warning")
	}
}
func TestEmptyReportValidAndNoFalseSafeClaim(t *testing.T) {
	r := vulnerabilityprocessing.Report{SchemaVersion: vulnerabilityprocessing.SchemaVersion, SourceSchemaVersion: dependencyscan.SchemaVersion, ScannerStatus: scannercontract.Completed,
		Summary: vulnerabilityprocessing.Summary{SeverityCounts: map[string]int{}, PriorityCounts: map[string]int{}}}
	out, err := Validate(r)
	if err != nil || !out.Valid || out.Processed != 0 {
		t.Fatalf("empty report should be valid, not proof safe: %+v %v", out, err)
	}
}
