package scanners

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"scanova/backend/pkg/scannercontract"
)

// Task 1 validates the Go-to-Trivy CLI contract without pulling any image.
// Real container vulnerability scans are covered in M5 Task 2.
func TestM5TrivyAdapterCommandAndResult(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.Container
	runner := &fakeRunner{data: []byte(`{"SchemaVersion":2,"ArtifactName":"alpine:3.19","ArtifactType":"container_image","Results":[]}`)}
	adapter, err := New(scannercontract.Container, Config{
		Runner: runner, ArtifactsDir: root, ContainerImage: "alpine:3.19",
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := adapter.Run(context.Background(), req)
	if err != nil {
		t.Fatalf("Trivy adapter failed: %v", err)
	}
	wantArgs := []string{"image", "--quiet", "--format", "json", "--scanners", "vuln,misconfig", "--image-config-scanners", "misconfig", "alpine:3.19"}
	if runner.gotBin != "trivy" || !reflect.DeepEqual(runner.gotArgs, wantArgs) {
		t.Fatalf("incorrect Trivy invocation: binary=%q args=%q", runner.gotBin, runner.gotArgs)
	}
	if got.ScannerType != scannercontract.Container || got.ScanID != req.ScanID || len(got.Findings) != 0 {
		t.Fatalf("incorrect normalized result: %+v", got)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("invalid scanner contract: %v", err)
	}
	t.Log("PASS: Go container scanner invokes Trivy with JSON vuln/misconfig flags")
}

func TestM5TrivyRequiresApprovedImage(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.Container
	runner := &fakeRunner{}
	adapter, err := New(scannercontract.Container, Config{Runner: runner, ArtifactsDir: root})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = adapter.Run(context.Background(), req); err == nil {
		t.Fatal("expected an error when the operator has not configured an image")
	}
	if runner.gotBin != "" {
		t.Fatal("Trivy unexpectedly ran without an approved image")
	}
}

func TestM5TrivyFailureDoesNotLeakCLIOutput(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.Container
	marker := "SYNTHETIC_SENSITIVE_MARKER"
	runner := &fakeRunner{data: []byte(marker), err: errors.New(marker)}
	adapter, err := New(scannercontract.Container, Config{
		Runner: runner, ArtifactsDir: root, ContainerImage: "alpine:3.19",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = adapter.Run(context.Background(), req)
	if err == nil {
		t.Fatal("expected Trivy CLI failure")
	}
	if strings.Contains(err.Error(), marker) {
		t.Fatal("sensitive scanner CLI output leaked")
	}
}
