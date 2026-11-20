package scanners

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scanova/backend/pkg/scannercontract"
)

// Task 4: raw secret evidence is not part of the public scanner result,
// and the raw Gitleaks report is removed after scanning.
func TestM4SecurityRedactsAndRemovesTemporaryReport(t *testing.T) {
	req, artifactRoot := setup(t)
	req.ScannerType = scannercontract.Secret
	secret := strings.Join([]string{"SYNTHETIC_M4", "_PRIVATE_VALUE_", "T4_ONLY"}, "")
	raw := []byte(`[{"RuleID":"generic-api-key", "Description":"Synthetic credential detected",
      "File":"test/config.env", "StartLine":12, "Fingerprint":"m4-security-case:12",
      "Secret":"` + secret + `", "Match":"TOKEN=` + secret + `", "Line":"TOKEN=` + secret + `",
      "Commit":"synthetic-commit", "Author":"test-user"}]`)

	runner := &fakeRunner{data: raw, writeReport: true}
	adapter, err := New(scannercontract.Secret, Config{Runner: runner, ArtifactsDir: artifactRoot})
	if err != nil {
		t.Fatal(err)
	}

	result, err := adapter.Run(context.Background(), req)
	if err != nil {
		t.Fatalf("secret scanner failed: %v", err)
	}
	if err := result.Validate(); err != nil {
		t.Fatalf("invalid normalized result: %v", err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result.Findings))
	}
	if result.Findings[0].EvidenceRedacted != "[REDACTED]" {
		t.Fatal("scanner did not mark detection evidence as redacted")
	}

	publicJSON, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(publicJSON), secret) || strings.Contains(string(publicJSON), "TOKEN=") {
		t.Fatal("raw synthetic secret leaked into public result")
	}

	var report string
	for i, arg := range runner.gotArgs {
		if arg == "--report-path" && i+1 < len(runner.gotArgs) {
			report = runner.gotArgs[i+1]
			break
		}
	}
	if report == "" {
		t.Fatal("Gitleaks private report path not set")
	}
	if _, err := os.Stat(report); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("temporary raw Gitleaks report was not deleted")
	}
	if _, err := os.Stat(filepath.Dir(report)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("temporary report directory was not deleted")
	}
	t.Log("PASS: no raw secret in public output; private report and directory removed")
}

// Even scanner failures must not expose raw stderr or leave report files behind.
func TestM4SecurityFailureDoesNotExposeOrRetainSecret(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.Secret
	secret := strings.Join([]string{"SYNTHETIC_M4", "_ERROR_DETAIL_", "T4_ONLY"}, "")
	runner := &fakeRunner{
		data:        []byte(`[{"Secret":"` + secret + `"}]`),
		err:         errors.New("simulated CLI failure: " + secret),
		writeReport: true,
	}
	adapter, err := New(scannercontract.Secret, Config{Runner: runner, ArtifactsDir: root})
	if err != nil {
		t.Fatal(err)
	}

	result, runErr := adapter.Run(context.Background(), req)
	if runErr == nil {
		t.Fatal("expected scanner failure")
	}
	if strings.Contains(runErr.Error(), secret) {
		t.Fatal("CLI secret leaked via error message")
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), secret) {
		t.Fatal("CLI secret leaked via scanner result")
	}

	for i, arg := range runner.gotArgs {
		if arg == "--report-path" && i+1 < len(runner.gotArgs) {
			if _, err := os.Stat(runner.gotArgs[i+1]); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("temporary raw report survived failed scan")
			}
			t.Log("PASS: CLI failure sanitized and temporary report removed")
			return
		}
	}
	t.Fatal("scanner did not request a private Gitleaks report")
}
