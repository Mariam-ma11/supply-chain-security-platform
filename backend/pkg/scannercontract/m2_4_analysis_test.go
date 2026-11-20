package scannercontract

import "testing"

func TestM24ReportContract(t *testing.T) {
	r := Result{ContractVersion: ContractVersion, ScanID: "scan", ScannerType: Dependency, Status: Completed, Findings: []Finding{}, Errors: []ScanError{}, DependencyAnalysis: []byte(`{"schema_version":"m2.3-v1"}`)}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	r.ScannerType = SBOM
	if err := r.Validate(); err == nil {
		t.Fatal("non-dependency report accepted")
	}
	r.ScannerType = Dependency
	r.DependencyAnalysis = []byte("not-json")
	if err := r.Validate(); err == nil {
		t.Fatal("broken JSON accepted")
	}
	r.DependencyAnalysis = make([]byte, 4<<20+1)
	if err := r.Validate(); err == nil {
		t.Fatal("oversized report accepted")
	}
}
