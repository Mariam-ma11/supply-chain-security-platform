package scanners

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"scanova/backend/pkg/scannercontract"
)

func TestM3ScannerIntegratesProvidedEdges(t *testing.T) {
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
		Runner:          runner,
		ArtifactsDir:    root,
		SBOMEdgesScanID: req.ScanID,
		SBOMEdges: []moduleEdge{
			{
				FromPURL: "pkg:golang/example.com/a@v1",
				ToPURL:   "pkg:golang/example.com/b@v2",
			},
		},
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
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}

	if err := json.Unmarshal(saved, &bom); err != nil {
		t.Fatal(err)
	}

	if len(bom.Dependencies) != 1 ||
		bom.Dependencies[0].Ref != "ref-a" ||
		len(bom.Dependencies[0].DependsOn) != 1 ||
		bom.Dependencies[0].DependsOn[0] != "ref-b" {
		t.Fatalf("graph not integrated: %+v", bom.Dependencies)
	}

	t.Log("SBOM scanner successfully integrated provided dependency edges")
}
