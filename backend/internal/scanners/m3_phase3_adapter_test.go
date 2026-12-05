package scanners

import (
	"context"
	"scanova/backend/pkg/scannercontract"
	"testing"
)

func TestM3Phase3RejectDanglingGraph(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.SBOM
	runner := &fakeRunner{data: []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"a","name":"a","version":"1"}],"dependencies":[{"ref":"a","dependsOn":["missing"]}]}`)}
	impl, e := New(scannercontract.SBOM, Config{Runner: runner, ArtifactsDir: root})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = impl.Run(context.Background(), req); e == nil {
		t.Fatal("accepted dangling relationship")
	}
}
