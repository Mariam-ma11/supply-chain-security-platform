package scanners

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scanova/backend/pkg/scannercontract"
)

type fakeRunner struct {
	data        []byte
	err         error
	writeReport bool
	gotBin      string
	gotArgs     []string
}

func (f *fakeRunner) Run(_ context.Context, bin string, args ...string) ([]byte, error) {
	f.gotBin = bin
	f.gotArgs = args
	if f.writeReport {
		for i, v := range args {
			if v == "--report-path" && i+1 < len(args) {
				if err := os.WriteFile(args[i+1], f.data, 0600); err != nil {
					return nil, err
				}
				return nil, f.err
			}
		}
	}
	return f.data, f.err
}
func setup(t *testing.T) (scannercontract.Request, string) {
	t.Helper()
	workspace := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(filepath.Join(workspace, ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	artifacts := filepath.Join(t.TempDir(), "artifacts")
	req := scannercontract.Request{ContractVersion: scannercontract.ContractVersion,
		ScanID: "723693c6-f8cc-4f18-8bf6-5366983f2540", ProjectID: "2fbb9555-769d-4ebf-991f-896e3d9b81c9",
		WorkspacePath: workspace}
	return req, artifacts
}
func TestOSVFindingsAreNormalized(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.Dependency
	runner := &fakeRunner{data: []byte(`{"results":[{"packages":[{"package":{"name":"example.org/lib","version":"1.2.3","ecosystem":"Go"},"vulnerabilities":[{"id":"GO-2025-001","database_specific":{"severity":"HIGH"}}]}]}]}`), err: errors.New("exit code 1 for vulnerabilities")}
	impl, err := New(scannercontract.Dependency, Config{Runner: runner, ArtifactsDir: root})
	if err != nil {
		t.Fatal(err)
	}
	got, err := impl.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if runner.gotBin != "osv-scanner" || len(got.Findings) != 1 || got.Findings[0].Severity != scannercontract.High {
		t.Fatalf("incorrect OSV mapping: %+v", got)
	}
	if got.Findings[0].PackageName != "example.org/lib" {
		t.Fatal(got.Findings[0])
	}
}
func TestSBOMWritesPrivateArtifactAndComponents(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.SBOM
	runner := &fakeRunner{data: []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"lib","version":"1.0","purl":"pkg:golang/lib@1.0"}]}`)}
	impl, _ := New(scannercontract.SBOM, Config{Runner: runner, ArtifactsDir: root})
	got, err := impl.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Components) != 1 || got.SBOM == nil || got.SBOM.Version != "1.6" {
		t.Fatalf("unexpected SBOM: %+v", got)
	}
	path := filepath.Join(root, got.SBOM.RelativePath)
	stat, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if stat.Mode().Perm() != 0600 {
		t.Fatalf("artifact is not private: %s", stat.Mode())
	}
	if _, err = impl.Run(context.Background(), req); err == nil {
		t.Fatal("overwrote existing SBOM")
	}
}
func TestGitleaksRawSecretNeverPersists(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.Secret
	raw := `[{"RuleID":"generic-api-key","Description":"Some secret","File":".env","StartLine":3,"Fingerprint":"abc:3","Secret":"SUPER_SECRET_VALUE","Match":"SUPER_SECRET_VALUE","Line":"TOKEN=SUPER_SECRET_VALUE"}]`
	runner := &fakeRunner{data: []byte(raw), writeReport: true}
	impl, _ := New(scannercontract.Secret, Config{Runner: runner, ArtifactsDir: root})
	result, err := impl.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 || result.Findings[0].EvidenceRedacted != "[REDACTED]" {
		t.Fatal(result)
	}
	for _, f := range result.Findings {
		if strings.Contains(f.Title, "SUPER_SECRET_VALUE") || strings.Contains(f.EvidenceRedacted, "SUPER_SECRET_VALUE") {
			t.Fatal("secret was not redacted")
		}
	}
	// Original private report is removed immediately.
	for i, a := range runner.gotArgs {
		if a == "--report-path" {
			if _, e := os.Stat(runner.gotArgs[i+1]); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("raw Gitleaks report was retained")
			}
		}
	}
}
func TestTrivyImageMapping(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.Container
	r := &fakeRunner{data: []byte(`{"Results":[{"Target":"alpine:3.18","Vulnerabilities":[{"VulnerabilityID":"CVE-2025-0001","PkgName":"openssl","InstalledVersion":"1.0","FixedVersion":"2.0","Severity":"CRITICAL"}]}]}`)}
	scanner, err := New(scannercontract.Container, Config{Runner: r, ArtifactsDir: root, ContainerImage: "depscope:test"})
	if err != nil {
		t.Fatal(err)
	}
	result, err := scanner.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if r.gotBin != "trivy" || result.Findings[0].Severity != scannercontract.Critical || result.Findings[0].FixedVersion != "2.0" {
		t.Fatalf("wrong trivy result: %+v", result)
	}
}
func TestMissingImageCannotPretendSuccess(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.Container
	scanner, err := New(scannercontract.Container, Config{Runner: &fakeRunner{}, ArtifactsDir: root})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scanner.Run(context.Background(), req); err == nil {
		t.Fatal("missing image should fail")
	}
}
func TestInvalidWorkspaceRejected(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.Dependency
	req.WorkspacePath = t.TempDir()
	scanner, _ := New(scannercontract.Dependency, Config{Runner: &fakeRunner{data: []byte(`{"results":[]}`)}, ArtifactsDir: root})
	if _, err := scanner.Run(context.Background(), req); err == nil {
		t.Fatal("unsafe workspace accepted")
	}
}
func TestTruncatedInvalidOutputFails(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.Dependency
	scanner, _ := New(scannercontract.Dependency, Config{Runner: &fakeRunner{data: []byte(`not-json`), err: errors.New("failed")}, ArtifactsDir: root})
	if _, err := scanner.Run(context.Background(), req); err == nil {
		t.Fatal("invalid scanner output accepted")
	}
}
