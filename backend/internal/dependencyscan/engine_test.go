package dependencyscan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"scanova/backend/pkg/scannercontract"
	"strings"
	"testing"
)

type stub struct {
	result  scannercontract.Result
	err     error
	request scannercontract.Request
}

func (s *stub) Type() scannercontract.ScannerType { return scannercontract.Dependency }
func (s *stub) Run(_ context.Context, req scannercontract.Request) (scannercontract.Result, error) {
	s.request = req
	return s.result, s.err
}
func workspace(t *testing.T, mod string) string {
	t.Helper()
	p := t.TempDir()
	if err := os.Mkdir(filepath.Join(p, ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, "go.mod"), []byte(mod), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}
func result(findings ...scannercontract.Finding) scannercontract.Result {
	return scannercontract.Result{ContractVersion: scannercontract.ContractVersion, ScanID: "m2-2-local-readonly", ScannerType: scannercontract.Dependency, Status: scannercontract.Completed, Findings: findings, Errors: []scannercontract.ScanError{}}
}
func finding(id, name, version string) scannercontract.Finding {
	return scannercontract.Finding{ID: id, Title: "Vulnerable " + name, Severity: scannercontract.Unknown, Category: "dependency", PackageName: name, InstalledVersion: version, VulnerabilityID: id}
}
func TestInventoryJoinsOSVWithoutLosingMetadata(t *testing.T) {
	p := workspace(t, "module example.test/demo\nrequire (\n example.test/direct v1.2.3\n golang.org/x/net v0.38.0 // indirect\n)\n")
	s := &stub{result: result(finding("GO-1", "golang.org/x/net", "0.38.0"), finding("GO-2", "example.test/direct", "v1.2.3"))}
	e, _ := New(s)
	r, err := e.Run(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if r.SchemaVersion != SchemaVersion || r.Summary.TotalDependencies != 2 || r.Summary.MatchedFindings != 2 || r.Summary.DirectDependencies != 1 || r.Summary.TransitiveDependencies != 1 {
		t.Fatalf("bad summary: %+v", r.Summary)
	}
	if r.Findings[0].Relationship != "direct" || r.Findings[1].Relationship != "transitive" || r.Findings[1].Manifest != "go.mod" {
		t.Fatalf("incorrect relationship: %+v", r.Findings)
	}
	if s.request.ScannerType != scannercontract.Dependency || s.request.WorkspacePath != p {
		t.Fatalf("wrong scanner request: %+v", s.request)
	}
}
func TestUnmatchedKeepsFindings(t *testing.T) {
	p := workspace(t, "module example.test/demo\nrequire example.test/a v1.2.3\n")
	e, _ := New(&stub{result: result(finding("OSV1", "example.test/a", "1.2.4"), finding("OSV2", "something-else", "5"))})
	r, err := e.Run(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if r.Summary.UnmatchedFindings != 2 || r.Summary.TotalFindings != 2 || len(r.Findings) != 2 {
		t.Fatalf("unmatched dropped: %+v", r)
	}
	for _, f := range r.Findings {
		if f.Relationship != "unknown" || f.MatchStatus != Unmatched || f.Reason == "" {
			t.Fatalf("bad unmatched: %+v", f)
		}
	}
}
func TestAmbiguousDoesNotGuessRelationship(t *testing.T) {
	p := workspace(t, "module example.test/demo\nrequire example.test/a v1.2.3\n")
	if err := os.Mkdir(filepath.Join(p, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, "nested", "go.mod"), []byte("module example.test/nested\nrequire example.test/a v1.2.3 // indirect\n"), 0600); err != nil {
		t.Fatal(err)
	}
	e, _ := New(&stub{result: result(finding("OSV1", "example.test/a", "1.2.3"))})
	r, err := e.Run(context.Background(), p)
	if err != nil || r.Summary.AmbiguousFindings != 1 || r.Findings[0].Relationship != "unknown" {
		t.Fatalf("ambiguous result: %+v, %v", r, err)
	}
}
func TestAbsentManifestIsNotClean(t *testing.T) {
	e, _ := New(&stub{result: result()})
	_, err := e.Run(context.Background(), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "no supported") {
		t.Fatalf("want no manifest error: %v", err)
	}
}
func TestScannerErrorsAndMismatchedResults(t *testing.T) {
	p := workspace(t, "module example.test/demo\nrequire example.test/a v1.2.3\n")
	s := &stub{err: errors.New("execution problem")}
	e, _ := New(s)
	if _, err := e.Run(context.Background(), p); err == nil {
		t.Fatal("ignored scanner error")
	}
	s.err = nil
	s.result = result()
	s.result.ScanID = "wrong"
	if _, err := e.Run(context.Background(), p); err == nil {
		t.Fatal("accepted wrong scan")
	}
	s.result = result()
	s.result.Status = scannercontract.Failed
	s.result.Errors = []scannercontract.ScanError{{Code: "F", Message: "failed"}}
	if _, err := e.Run(context.Background(), p); err == nil {
		t.Fatal("accepted failed scan")
	}
}
func TestPartialScanIsLabeled(t *testing.T) {
	p := workspace(t, "module example.test/demo\nrequire example.test/a v1.2.3\n")
	r := result()
	r.Status = scannercontract.Partial
	e, _ := New(&stub{result: r})
	report, err := e.Run(context.Background(), p)
	if err != nil || report.ScannerStatus != scannercontract.Partial || len(report.Warnings) == 0 {
		t.Fatalf("partial result: %+v %v", report, err)
	}
}
func TestCancellationAndStrictVersions(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("nil accepted")
	}
	if versionEqual("npm", "v1.2.3", "1.2.3") {
		t.Fatal("npm mismatched version considered equal")
	}
	p := workspace(t, "module example.test/demo\nrequire example.test/a v1.2.3\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e, _ := New(&stub{result: result()})
	if _, err := e.Run(ctx, p); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancelled: %v", err)
	}
}
