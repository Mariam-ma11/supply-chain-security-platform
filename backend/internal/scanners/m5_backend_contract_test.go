package scanners

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"scanova/backend/pkg/scannercontract"
)

// Exercise the actual Go container adapter and the normalized result contract
// consumed by the orchestrator. Uses the synthetic Trivy report from M5 Task 4.
// Database writes and HTTP retrieval are verified separately.
func TestM5BackendReceivesContainerVulnerabilitiesAndMisconfigurations(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.Container
	runner := &fakeRunner{data: m5FixtureReport()}
	adapter, err := New(scannercontract.Container, Config{
		Runner: runner, ArtifactsDir: root, ContainerImage: "alpine:3.17.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := adapter.Run(context.Background(), req)
	if err != nil {
		t.Fatalf("Go container adapter failed: %v", err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("orchestrator result rejected: %v", err)
	}
	if got.ScanID != req.ScanID || got.ScannerType != scannercontract.Container {
		t.Fatalf("scan attribution was lost: scan=%s type=%s", got.ScanID, got.ScannerType)
	}
	if len(got.Findings) != 3 {
		t.Fatalf("expected 1 CVE and 2 config findings, got %d", len(got.Findings))
	}

	cve, configs := 0, 0
	risks := map[string]int{}
	ids := map[string]bool{}
	for _, f := range got.Findings {
		if f.ID == "" || f.Title == "" || f.Category == "" || !f.Severity.Valid() {
			t.Fatalf("invalid finding metadata: %+v", f)
		}
		if ids[f.ID] {
			t.Fatalf("duplicate finding ID: %s", f.ID)
		}
		ids[f.ID] = true
		if f.VulnerabilityID == "CVE-2026-99999" {
			cve++
			if f.Severity != scannercontract.Severity("HIGH") {
				t.Fatalf("CVE severity changed: %s", f.Severity)
			}
		}
		if strings.Contains(strings.ToLower(f.Category), "misconfig") {
			configs++
			risks[strings.ToUpper(string(f.Severity))]++
			if f.FilePath == "" {
				t.Fatalf("config target/path missing for %s", f.ID)
			}
			if f.EvidenceRedacted != "" {
				t.Fatalf("container config raw evidence unexpectedly stored: %s", f.ID)
			}
		}
	}
	if cve != 1 || configs != 2 || risks["HIGH"] != 1 || risks["LOW"] != 1 {
		t.Fatalf("incorrect backend finding mix: CVE=%d misconfig=%d severity=%v", cve, configs, risks)
	}
	public, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(public, []byte("M5_PRIVATE_CANARY_NEVER_EMIT")) {
		t.Fatal("raw image configuration leaked into backend result")
	}
	if runner.gotBin != "trivy" {
		t.Fatalf("unexpected scanner CLI: %s", runner.gotBin)
	}
	t.Log("PASS: Go -> normalized result contract: 1 CVE, 2 config findings, correct risk labels, no raw config leakage")
}
