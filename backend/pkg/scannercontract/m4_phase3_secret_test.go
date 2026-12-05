package scannercontract

import "testing"

func TestM4Phase3SecretContract(t *testing.T) {
	f := Finding{ID: "fixture", Title: "Potential secret: generic-api-key", Category: "secret", Severity: High, FilePath: "src/config.go", LineNumber: 4, EvidenceRedacted: "[REDACTED]"}
	result := Result{ContractVersion: ContractVersion, ScanID: "scan", ScannerType: Secret, Status: Completed, Findings: []Finding{f}}
	if err := result.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Finding){func(f *Finding) { f.EvidenceRedacted = "raw" }, func(f *Finding) { f.PackageName = "raw" }, func(f *Finding) { f.Title = "raw" }, func(f *Finding) { f.FilePath = "../private" }, func(f *Finding) { f.Category = "dependency" }} {
		bad := f
		change(&bad)
		result.Findings = []Finding{bad}
		if result.Validate() == nil {
			t.Fatal("unsafe contract accepted")
		}
	}
}
