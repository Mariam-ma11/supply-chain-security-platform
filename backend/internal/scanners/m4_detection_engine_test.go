package scanners

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scanova/backend/pkg/scannercontract"
)

// Task 2 exercises the real default Gitleaks detection rules, not mocked output.
// Fixture tokens are synthetic, assembled only at runtime, and never committed
// as complete token strings or printed into logs.
func TestM4DetectionEngineFindsSyntheticSecrets(t *testing.T) {
	if _, err := exec.LookPath("gitleaks"); err != nil {
		t.Skip("gitleaks not installed")
	}
	req, artifacts := setup(t)
	req.ScannerType = scannercontract.Secret

	// Use high-entropy, synthetic token shapes; avoid common stopword samples.
	githubPAT := strings.Join([]string{"gh", "p_", "wA9mK2pLxN4vRtQz", "Y6bC8dEfGhJlM0oPq1rS"}, "")
	oauthToken := strings.Join([]string{"gh", "o_", "Zk9Wv4Qm7Rb2Yx8L", "p3Cj6Ne0Ts5Hu1Da9Fo7"}, "")

	envDir := filepath.Join(req.WorkspacePath, "config")
	if err := os.MkdirAll(envDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(envDir, "secrets.env"), []byte("GITHUB_TOKEN="+githubPAT+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(req.WorkspacePath, "settings.yaml"), []byte("oauth_token: "+oauthToken+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(req.WorkspacePath, "README.txt"), []byte("Nothing sensitive in this file.\n"), 0600); err != nil {
		t.Fatal(err)
	}

	impl, err := New(scannercontract.Secret, Config{Runner: OSRunner{}, ArtifactsDir: artifacts})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	result, err := impl.Run(ctx, req)
	if err != nil {
		t.Fatalf("Gitleaks execution failed: %v", err)
	}
	if err := result.Validate(); err != nil {
		t.Fatalf("invalid scanner result: %v", err)
	}
	if result.Status != scannercontract.Completed {
		t.Fatalf("unexpected status: %s", result.Status)
	}
	if len(result.Findings) < 2 {
		t.Fatalf("expected at least 2 synthetic detections, got %d (check default Gitleaks rules)", len(result.Findings))
	}

	// Never leak original detection evidence into the structured API response.
	safePayload, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(safePayload), githubPAT) || strings.Contains(string(safePayload), oauthToken) {
		t.Fatal("synthetic secret leaked into scanner result")
	}
	t.Logf("PASS: real Gitleaks detected %d synthetic secret(s) across multiple files", len(result.Findings))
}

func TestM4DetectionEngineCleanDirectory(t *testing.T) {
	if _, err := exec.LookPath("gitleaks"); err != nil {
		t.Skip("gitleaks not installed")
	}
	req, artifacts := setup(t)
	req.ScannerType = scannercontract.Secret
	if err := os.WriteFile(filepath.Join(req.WorkspacePath, "config.yaml"), []byte("debug: false\nport: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	impl, err := New(scannercontract.Secret, Config{Runner: OSRunner{}, ArtifactsDir: artifacts})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	got, err := impl.Run(ctx, req)
	if err != nil {
		t.Fatalf("clean-directory Gitleaks scan failed: %v", err)
	}
	if err := got.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(got.Findings) != 0 {
		t.Fatalf("expected 0 detections in clean directory, got %d", len(got.Findings))
	}
	t.Log("PASS: clean fixture has no detections")
}
