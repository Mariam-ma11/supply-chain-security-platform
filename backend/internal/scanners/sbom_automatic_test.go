package scanners

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"scanova/backend/pkg/scannercontract"
)

func TestM3AutomaticSBOMIntegration(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.SBOM

	raw := []byte(`{
		"bomFormat":"CycloneDX",
		"specVersion":"1.6",
		"components":[
			{
				"bom-ref":"ref-a",
				"name":"example.com/a",
				"version":"v1",
				"purl":"pkg:golang/example.com/a@v1"
			},
			{
				"bom-ref":"ref-b",
				"name":"example.com/b",
				"version":"v2",
				"purl":"pkg:golang/example.com/b@v2"
			}
		]
	}`)

	runner := &fakeRunner{data: raw}

	impl, err := New(scannercontract.SBOM, Config{
		Runner:       runner,
		ArtifactsDir: root,
	})
	if err != nil {
		t.Fatal(err)
	}

	result, err := impl.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}

	if result.SBOM == nil {
		t.Fatal("missing SBOM artifact")
	}

	saved, err := os.ReadFile(filepath.Join(root, result.SBOM.RelativePath))
	if err != nil {
		t.Fatal(err)
	}

	var bom struct {
		Dependencies []json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(saved, &bom); err != nil {
		t.Fatal(err)
	}

	t.Logf("Saved dependency entries: %d", len(bom.Dependencies))
	t.Logf("Scanner binary: %s", runner.gotBin)

	if runner.gotBin != "syft" {
		t.Fatal("SBOM scanner did not use Syft")
	}
}
