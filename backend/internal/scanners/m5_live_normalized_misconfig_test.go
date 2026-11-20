//go:build m5live

package scanners

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"

	"scanova/backend/pkg/scannercontract"
)

// End-to-end adapter normalization against a public registry image; no container is executed.
func TestM5LiveNormalizedMisconfigurationFindings(t *testing.T) {
	if _, err := exec.LookPath("trivy"); err != nil {
		t.Fatal(err)
	}
	req, root := setup(t)
	req.ScannerType = scannercontract.Container
	adapter, err := New(scannercontract.Container, Config{
		Runner: OSRunner{}, ArtifactsDir: root, ContainerImage: "alpine:3.17.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	res, err := adapter.Run(ctx, req)
	if err != nil {
		t.Fatalf("live Trivy scan failed: %v", err)
	}
	if err := res.Validate(); err != nil {
		t.Fatal(err)
	}
	count := 0
	severities := map[string]int{}
	for _, f := range res.Findings {
		if !strings.Contains(strings.ToLower(f.Category), "misconfig") {
			continue
		}
		count++
		if f.ID == "" || f.Title == "" || !f.Severity.Valid() {
			t.Fatalf("invalid config finding: %+v", f)
		}
		severities[string(f.Severity)]++
	}
	if count == 0 {
		t.Fatal("Trivy CLI detected config issues previously, but Go result contained none")
	}
	t.Logf("PASS: Go adapter returned %d real image misconfiguration finding(s), risks=%v", count, severities)
}
