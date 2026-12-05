package scanners

import (
	"context"
	"encoding/json"
	"reflect"
	"scanova/backend/pkg/scannercontract"
	"strings"
	"testing"
)

func TestM5Phase3InvalidReferenceNeverInvokesTrivy(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.Container
	for _, image := range []string{"--help", "https://registry.example/image", "repo:tag --debug", "user:PRIVATE_CANARY@registry/image"} {
		runner := &fakeRunner{}
		adapter, err := New(scannercontract.Container, Config{Runner: runner, ArtifactsDir: root, ContainerImage: image})
		if err == nil {
			_, err = adapter.Run(context.Background(), req)
		}
		if err == nil || runner.gotBin != "" {
			t.Fatal("invalid reference reached scanner or was accepted")
		}
		if strings.Contains(err.Error(), "PRIVATE_CANARY") {
			t.Fatal("reference leaked in error")
		}
	}
}
func TestM5Phase3NormalizedFindingsStable(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.Container
	runner := &fakeRunner{data: []byte(`{"SchemaVersion":2,"ArtifactName":"alpine:3.17.1","ArtifactType":"container_image","Results":[{"Target":"alpine:3.17.1","Class":"os-pkgs","Type":"alpine","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-99999","PkgName":"busybox","InstalledVersion":"1.35.0","Severity":"HIGH","Title":"Synthetic fixture"}]},{"Target":"alpine:3.17.1","Class":"config","Type":"dockerfile","Misconfigurations":[{"ID":"DS-0002","AVDID":"AVD-DS-0002","Title":"Run as non-root user","Severity":"HIGH","Description":"M5_PHASE3_PRIVATE_CANARY","CauseMetadata":{"StartLine":3,"Code":{"Lines":[{"Content":"M5_PHASE3_PRIVATE_CANARY"}]}}}]}]}`)}
	adapter, err := New(scannercontract.Container, Config{Runner: runner, ArtifactsDir: root, ContainerImage: "alpine:3.17.1"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := adapter.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	b, err := adapter.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.Validate(); err != nil {
		t.Fatal(err)
	}
	if a.ScanID != req.ScanID || a.ScannerType != scannercontract.Container || len(a.Findings) < 2 {
		t.Fatal("missing container findings or attribution")
	}
	if !reflect.DeepEqual(a.Findings, b.Findings) {
		t.Fatal("non-deterministic normalized findings")
	}
	seen := map[string]bool{}
	misconfig := false
	for _, f := range a.Findings {
		if f.ID == "" || seen[f.ID] {
			t.Fatal("missing or duplicate finding ID")
		}
		seen[f.ID] = true
		if strings.Contains(strings.ToLower(f.Category), "misconfig") {
			misconfig = true
		}
	}
	if !misconfig {
		t.Fatal("missing misconfiguration")
	}
	raw, err := json.Marshal(a.Findings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "M5_PHASE3_PRIVATE_CANARY") {
		t.Fatal("raw private evidence exposed")
	}
	if runner.gotBin != "trivy" || !strings.Contains(strings.Join(runner.gotArgs, " "), "--image-config-scanners misconfig") {
		t.Fatal("Phase 2 image configuration scanner missing")
	}
}
