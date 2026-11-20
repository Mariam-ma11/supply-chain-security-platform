package scanners

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"scanova/backend/pkg/scannercontract"
)

// Task 1 validates the already-implemented Go -> Gitleaks CLI integration
// with an isolated, known-clean workspace. Secret detection cases belong to Task 2.
func TestM4RealGitleaksCLIIntegration(t *testing.T) {
	if _, err := exec.LookPath("gitleaks"); err != nil {
		t.Skip("gitleaks not available on this test runner")
	}

	req, root := setup(t)
	req.ScannerType = scannercontract.Secret
	if err := os.WriteFile(filepath.Join(req.WorkspacePath, "README.txt"),
		[]byte("M4 isolated integration fixture. No credentials.\n"), 0600); err != nil {
		t.Fatal(err)
	}

	impl, err := New(scannercontract.Secret, Config{
		Runner: OSRunner{}, ArtifactsDir: root,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := impl.Run(ctx, req)
	if err != nil {
		t.Fatalf("real Gitleaks adapter failed: %v", err)
	}
	if err := result.Validate(); err != nil {
		t.Fatalf("invalid scanner contract: %v", err)
	}
	if result.Status != scannercontract.Completed || result.ScannerType != scannercontract.Secret {
		t.Fatalf("unexpected scanner result: status=%s scanner=%s", result.Status, result.ScannerType)
	}
	if len(result.Findings) != 0 {
		t.Fatalf("clean fixture produced %d findings", len(result.Findings))
	}
}
