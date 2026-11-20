package dependencyintegration

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"scanova/backend/internal/vulnerabilityprocessing"
	"scanova/backend/pkg/scannercontract"
	"strings"
	"testing"
)

type fakeOSV struct {
	calls  *int
	result scannercontract.Result
}

func (fakeOSV) Type() scannercontract.ScannerType { return scannercontract.Dependency }
func (f fakeOSV) Run(_ context.Context, req scannercontract.Request) (scannercontract.Result, error) {
	(*f.calls)++
	r := f.result
	r.ScanID = req.ScanID
	return r, nil
}

type fakeProvider struct{}

func (fakeProvider) Lookup(_ context.Context, id string) (vulnerabilityprocessing.Advisory, error) {
	if id != "GHSA-test-0001" {
		return vulnerabilityprocessing.Advisory{}, errors.New("unexpected advisory")
	}
	r := vulnerabilityprocessing.Advisory{ID: id, Aliases: []string{"CVE-2026-12345"}}
	raw := `{"id":"GHSA-test-0001","aliases":["CVE-2026-12345"],"affected":[{"package":{"name":"example.com/library","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"v1.2.4"}]}]}]}`
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return r, err
	}
	return r, nil
}
func TestRunSingleOSVInvocationAndNormalizedReport(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/app\n\ngo 1.23\n\nrequire example.com/library v1.2.3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	f := scannercontract.Finding{ID: "one", Category: "dependency", Title: "Vulnerable library", Severity: scannercontract.Critical, PackageName: "example.com/library", InstalledVersion: "1.2.3", VulnerabilityID: "GHSA-test-0001"}
	base := fakeOSV{calls: &calls, result: scannercontract.Result{ContractVersion: scannercontract.ContractVersion, ScannerType: scannercontract.Dependency, Status: scannercontract.Completed, Findings: []scannercontract.Finding{f, f}, Errors: []scannercontract.ScanError{}}}
	adapter, err := New(base, fakeProvider{})
	if err != nil {
		t.Fatal(err)
	}
	req := scannercontract.Request{ContractVersion: scannercontract.ContractVersion, ScanID: "scan-id", ProjectID: "project-id", ScannerType: scannercontract.Dependency, WorkspacePath: dir}
	result, err := adapter.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("OSV called %d times", calls)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("want deduplicated finding, got %d", len(result.Findings))
	}
	if result.Findings[0].FixedVersion != "v1.2.4" || result.Findings[0].VulnerabilityID != "CVE-2026-12345" {
		t.Fatalf("missing fixed version/alias: %+v", result.Findings[0])
	}
	var report vulnerabilityprocessing.Report
	if err = json.Unmarshal(result.DependencyAnalysis, &report); err != nil {
		t.Fatal(err)
	}
	if report.SchemaVersion != vulnerabilityprocessing.SchemaVersion || report.Findings[0].Relationship != "direct" || report.Summary.CollapsedDuplicates != 1 {
		t.Fatalf("wrong report %+v", report)
	}
	if !strings.Contains(report.Findings[0].FixEvidence, "not independently verified") {
		t.Fatalf("lost caveat: %s", report.Findings[0].FixEvidence)
	}
}
func TestRejectsInvalidTargetAndKeepsOfflineFixUnknown(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/app\n\ngo 1.23\n\nrequire example.com/library v1.2.3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	base := fakeOSV{calls: &calls, result: scannercontract.Result{ContractVersion: scannercontract.ContractVersion, ScannerType: scannercontract.Dependency, Status: scannercontract.Completed, Findings: []scannercontract.Finding{{ID: "one", Title: "finding", Category: "dependency", Severity: scannercontract.Unknown, PackageName: "example.com/library", InstalledVersion: "1.2.3", VulnerabilityID: "GO-2026-1234"}}, Errors: []scannercontract.ScanError{}}}
	adapter, _ := New(base, nil)
	req := scannercontract.Request{ContractVersion: scannercontract.ContractVersion, ScanID: "scan-id", ProjectID: "project-id", ScannerType: scannercontract.Dependency, WorkspacePath: dir}
	result, err := adapter.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 || result.Findings[0].FixedVersion != "" {
		t.Fatalf("offline guessed fixed version: %+v", result.Findings)
	}
	req.ScannerType = scannercontract.Secret
	if _, err = adapter.Run(context.Background(), req); err == nil {
		t.Fatal("wrong scanner type accepted")
	}
	if calls != 1 {
		t.Fatalf("OSV unexpectedly called %d times", calls)
	}
}
