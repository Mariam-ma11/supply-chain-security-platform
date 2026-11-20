package scanners

import (
	"context"
	"reflect"
	"testing"

	"scanova/backend/pkg/scannercontract"
)

// Task 3: verify image *configuration* checks are requested as well as file checks.
// Trivy --scanners misconfig alone does not inspect Docker image history/configuration.
func TestM5ImageConfigScanningIsEnabled(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.Container
	runner := &fakeRunner{data: []byte(`{"SchemaVersion":2,"ArtifactName":"alpine:3.17.1","ArtifactType":"container_image","Results":[]}`)}
	scanner, err := New(scannercontract.Container, Config{
		Runner: runner, ArtifactsDir: root, ContainerImage: "alpine:3.17.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := scanner.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if err := result.Validate(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"image", "--quiet", "--format", "json", "--scanners", "vuln,misconfig",
		"--image-config-scanners", "misconfig", "alpine:3.17.1",
	}
	if runner.gotBin != "trivy" || !reflect.DeepEqual(runner.gotArgs, want) {
		t.Fatalf("Trivy image config scanner not enabled: bin=%q args=%q, want=%q", runner.gotBin, runner.gotArgs, want)
	}
	t.Log("PASS: Go adapter requests vulnerability, embedded-IaC and image configuration misconfiguration checks")
}
