package scanners

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"

	"scanova/backend/pkg/scannercontract"
)

func TestM4BackendReceivesOnlyNormalizedRedactedFindings(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.Secret
	// Synthetic fixture only, never a usable credential.
	const canary = "M4_TEST_ONLY_NOT_A_REAL_SECRET_84261"
	raw := []byte(`[{"RuleID":"generic-api-key","Description":"Synthetic test secret","File":"src/config.go","StartLine":17,"Fingerprint":"fixture:17","Secret":"` + canary + `","Match":"` + canary + `","Line":"API_KEY=` + canary + `"}]`)
	runner := &fakeRunner{data: raw, writeReport: true}
	adapter, err := New(scannercontract.Secret, Config{Runner: runner, ArtifactsDir: root})
	if err != nil {
		t.Fatal(err)
	}
	got, err := adapter.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("invalid result contract: %v", err)
	}
	if len(got.Findings) != 1 {
		t.Fatalf("expected 1 normalized finding, got %d", len(got.Findings))
	}
	finding := got.Findings[0]
	if finding.FilePath != "src/config.go" || finding.LineNumber != 17 || finding.EvidenceRedacted != "[REDACTED]" {
		t.Fatalf("incorrect normalized metadata: file=%q line=%d evidence=%q", finding.FilePath, finding.LineNumber, finding.EvidenceRedacted)
	}
	if runner.gotBin != "gitleaks" {
		t.Fatalf("unexpected scanner: %q", runner.gotBin)
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(canary)) {
		t.Fatal("raw secret leaked into backend result JSON")
	}
	for i, arg := range runner.gotArgs {
		if arg == "--report-path" && i+1 < len(runner.gotArgs) {
			if _, err := os.Stat(runner.gotArgs[i+1]); !os.IsNotExist(err) {
				t.Fatal("raw temporary Gitleaks report was retained")
			}
		}
	}
	t.Log("PASS: secret scanner output is normalized, validated and redacted before backend persistence")
}
