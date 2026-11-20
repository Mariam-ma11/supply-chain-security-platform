package scannercontract

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRequestExamples(t *testing.T) {
	paths, err := filepath.Glob("../../docs/contracts/*-input.json")
	if err != nil || len(paths) == 0 {
		t.Fatal("missing input examples", err)
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var req Request
		if err = json.Unmarshal(data, &req); err != nil {
			t.Fatal(err)
		}
		if err = req.Validate(); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
}
func TestResultExamples(t *testing.T) {
	paths, err := filepath.Glob("../../docs/contracts/*-output.json")
	if err != nil || len(paths) == 0 {
		t.Fatal("missing output examples", err)
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var res Result
		if err = json.Unmarshal(data, &res); err != nil {
			t.Fatal(err)
		}
		if err = res.Validate(); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
}
func TestRejectInvalidRequest(t *testing.T) {
	r := Request{ContractVersion: ContractVersion, ScanID: "s1", ProjectID: "p1", ScannerType: Dependency, WorkspacePath: "relative/path"}
	if r.Validate() == nil {
		t.Fatal("expected invalid workspace path")
	}
}
func TestRejectFailedResultWithoutError(t *testing.T) {
	r := Result{ContractVersion: ContractVersion, ScanID: "s1", ScannerType: Dependency, Status: Failed}
	if r.Validate() == nil {
		t.Fatal("expected validation error")
	}
}
