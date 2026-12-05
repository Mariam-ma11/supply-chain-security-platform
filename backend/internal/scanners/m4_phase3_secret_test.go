package scanners

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"scanova/backend/pkg/scannercontract"
)

const m4Canary = "M4_SYNTHETIC_TEST_CANARY_47291"

func TestM4Phase3NormalizeAndDedup(t *testing.T) {
	raw := `[{"RuleID":"generic-api-key","File":"src/config.go","StartLine":7,"Secret":"` + m4Canary + `","Match":"` + m4Canary + `","Fingerprint":"` + m4Canary + `"},{"RuleID":"generic-api-key","File":"src/config.go","StartLine":7},{"RuleID":"generic-api-key","File":"src/config.go","StartLine":8},{"RuleID":"` + m4Canary + `","File":"` + m4Canary + `/config.go","StartLine":1,"Secret":"` + m4Canary + `"}]`
	got, err := parseGitleaks([]byte(raw))
	if err != nil || len(got) != 3 {
		t.Fatalf("unexpected normalization: %d, %v", len(got), err)
	}
	if got[0].ID == got[1].ID || got[0].FilePath != "src/config.go" || got[0].LineNumber != 7 || got[2].FilePath != "[REDACTED]" {
		t.Fatal("location or identity normalization failed")
	}
	encoded, _ := json.Marshal(got)
	if strings.Contains(string(encoded), m4Canary) {
		t.Fatal("canary escaped")
	}
	for _, f := range got {
		if f.EvidenceRedacted != "[REDACTED]" || f.Category != "secret" || f.Severity != scannercontract.High {
			t.Fatal("invalid metadata")
		}
	}
}
func TestM4Phase3MalformedReports(t *testing.T) {
	for _, raw := range []string{"", "null", "{}", "[", "[null]", `[{"StartLine":-1}]`} {
		if _, err := parseGitleaks([]byte(raw)); err == nil {
			t.Fatal("malformed report accepted")
		}
	}
	if f, err := parseGitleaks([]byte("[]")); err != nil || len(f) != 0 {
		t.Fatal("clean scan rejected")
	}
}
func TestM4Phase3AdapterBoundary(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.Secret
	for _, tc := range []struct {
		name    string
		runner  *fakeRunner
		wantErr bool
	}{
		{"missing", &fakeRunner{}, true}, {"failure", &fakeRunner{err: errors.New(m4Canary), writeReport: true, data: []byte("[]")}, true}, {"clean", &fakeRunner{writeReport: true, data: []byte("[]")}, false}, {"bad json", &fakeRunner{writeReport: true, data: []byte(m4Canary)}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			impl, _ := New(scannercontract.Secret, Config{Runner: tc.runner, ArtifactsDir: root})
			result, err := impl.Run(context.Background(), req)
			if (err != nil) != tc.wantErr {
				t.Fatal("unexpected result state")
			}
			if err != nil && strings.Contains(err.Error(), m4Canary) {
				t.Fatal("leaked diagnostic")
			}
			if err == nil && result.Validate() != nil {
				t.Fatal("invalid result")
			}
			args := tc.runner.gotArgs
			if !strings.Contains(strings.Join(args, " "), "--redact=100") {
				t.Fatal("CLI redaction not enabled")
			}
			for i, v := range args {
				if v == "--report-path" {
					if _, e := os.Stat(filepath.Dir(args[i+1])); !os.IsNotExist(e) {
						t.Fatal("temporary directory remained")
					}
				}
			}
		})
	}
}
func TestM4Phase3RealGitleaks(t *testing.T) {
	if _, err := exec.LookPath("gitleaks"); err != nil {
		t.Skip("Gitleaks not installed")
	}
	req, root := setup(t)
	req.ScannerType = scannercontract.Secret
	config := `title = "M4 synthetic test"
[[rules]]
id = "m4-fixture"
description = "Synthetic fixture"
regex = '''M4_SYNTHETIC_TEST_CANARY_[0-9]{5}'''
`
	if err := os.WriteFile(filepath.Join(req.WorkspacePath, ".gitleaks.toml"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(req.WorkspacePath, "fixture.txt"), []byte(m4Canary), 0600); err != nil {
		t.Fatal(err)
	}
	impl, _ := New(scannercontract.Secret, Config{ArtifactsDir: root})
	result, err := impl.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) == 0 {
		t.Fatal("real Gitleaks did not detect synthetic fixture")
	}
	data, _ := json.Marshal(result)
	if strings.Contains(string(data), m4Canary) {
		t.Fatal("real scanner leaked canary")
	}
}
