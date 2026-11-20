package scanners

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"scanova/backend/pkg/scannercontract"
)

// Synthetic Trivy report: one CVE plus two Docker image configuration findings.
// The canary is confined to raw report content and must not reach normalized JSON.
func m5FixtureReport() []byte {
	return []byte(`{
      "SchemaVersion": 2, "ArtifactName": "alpine:3.17.1", "ArtifactType": "container_image",
      "Results": [
        {"Target": "alpine:3.17.1 (alpine 3.17.1)", "Class": "os-pkgs", "Type": "alpine",
         "Vulnerabilities": [{"VulnerabilityID":"CVE-2026-99999", "PkgName":"busybox",
           "InstalledVersion":"1.35.0", "Severity":"HIGH", "Title":"Synthetic package vulnerability"}]},
        {"Target": "alpine:3.17.1", "Class": "config", "Type": "dockerfile",
         "Misconfigurations": [
           {"ID":"DS-0002", "AVDID":"AVD-DS-0002", "Title":"Run as non-root user", "Severity":"HIGH",
            "CauseMetadata":{"StartLine":3, "Code":{"Lines":[{"Content":"M5_PRIVATE_CANARY_NEVER_EMIT"}]}},
            "Description":"M5_PRIVATE_CANARY_NEVER_EMIT"},
           {"ID":"DS-0026", "Title":"Define healthcheck", "Severity":"LOW",
            "CauseMetadata":{"StartLine":8}}
         ]}
      ]
    }`)
}

func m5MisconfigurationFindings(findings []scannercontract.Finding) []scannercontract.Finding {
	var out []scannercontract.Finding
	for _, f := range findings {
		if strings.Contains(strings.ToLower(f.Category), "misconfig") {
			out = append(out, f)
		}
	}
	return out
}

func TestM5ResultsNormalizationAndRiskClassification(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.Container
	runner := &fakeRunner{data: m5FixtureReport()}
	adapter, err := New(scannercontract.Container, Config{Runner: runner, ArtifactsDir: root, ContainerImage: "alpine:3.17.1"})
	if err != nil {
		t.Fatal(err)
	}
	result, err := adapter.Run(context.Background(), req)
	if err != nil {
		t.Fatalf("Go adapter rejected Trivy fixture: %v", err)
	}
	if err := result.Validate(); err != nil {
		t.Fatalf("normalized scanner contract invalid: %v", err)
	}
	if len(result.Findings) < 3 {
		t.Fatalf("expected one CVE and two image misconfigurations; got %d total findings", len(result.Findings))
	}
	mis := m5MisconfigurationFindings(result.Findings)
	if len(mis) != 2 {
		t.Fatalf("expected 2 normalized misconfigurations, got %d; categories=%v", len(mis), m5FixtureCategories(result.Findings))
	}
	risk := map[string]int{}
	seen := map[string]bool{}
	for _, f := range mis {
		if f.ID == "" || f.Title == "" || f.Category == "" || !f.Severity.Valid() {
			t.Fatalf("invalid normalized misconfiguration: %+v", f)
		}
		if f.FilePath == "" {
			t.Fatalf("lost misconfiguration target: %+v", f)
		}
		if seen[f.ID] {
			t.Fatalf("two different configuration rules share ID %q", f.ID)
		}
		seen[f.ID] = true
		risk[strings.ToUpper(string(f.Severity))]++
	}
	if risk["HIGH"] != 1 || risk["LOW"] != 1 {
		t.Fatalf("Trivy severity/risk not preserved: %v", risk)
	}
	hasCVE := false
	for _, f := range result.Findings {
		if f.VulnerabilityID == "CVE-2026-99999" {
			hasCVE = true
		}
	}
	if !hasCVE {
		t.Fatal("existing CVE normalization broke while adding misconfiguration support")
	}
	public, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(public, []byte("M5_PRIVATE_CANARY_NEVER_EMIT")) {
		t.Fatal("raw Dockerfile/config content leaked into normalized response")
	}
	t.Logf("PASS: preserved CVE and normalized %d config issues (HIGH=%d LOW=%d); no raw configuration leakage", len(mis), risk["HIGH"], risk["LOW"])
}

func m5FixtureCategories(findings []scannercontract.Finding) []string {
	cats := make([]string, 0, len(findings))
	for _, f := range findings {
		cats = append(cats, f.Category)
	}
	return cats
}

func TestM5ResultsDeterministicAndMalformedReport(t *testing.T) {
	a, err := parseTrivy(m5FixtureReport())
	if err != nil {
		t.Fatal(err)
	}
	b, err := parseTrivy(m5FixtureReport())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatal("identical Trivy report produced unstable finding IDs/order")
	}
	if _, err := parseTrivy([]byte(`{"Results":[`)); err == nil {
		t.Fatal("malformed JSON must fail")
	}
	empty, err := parseTrivy([]byte(`{"SchemaVersion":2,"Results":[]}`))
	if err != nil || len(empty) != 0 {
		t.Fatalf("clean scan should have zero findings: %v (%d)", err, len(empty))
	}
	t.Log("PASS: stable IDs, clean report, malformed JSON handled")
}

func TestM5ResultsRejectUnknownMisconfigurationSeverity(t *testing.T) {
	raw := []byte(`{"SchemaVersion":2,"Results":[{"Target":"image:tag","Misconfigurations":[{"ID":"DS-9999","Title":"Invalid risk value","Severity":"EXTREME"}]}]}`)
	if _, err := parseTrivy(raw); err == nil {
		t.Fatal("unsupported Trivy misconfiguration severity must not be silently dropped or downgraded")
	}
	t.Log("PASS: unrecognized risk classification rejected rather than silently misclassified")
}
