package scanners

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"scanova/backend/pkg/scannercontract"
)

func TestM3ScanGraphIsolation(t *testing.T) {
	req, root := setup(t)
	req.ScannerType = scannercontract.SBOM

	raw := []byte(`{
		"bomFormat":"CycloneDX",
		"specVersion":"1.6",
		"components":[
			{"bom-ref":"a","name":"a","version":"1",
			 "purl":"pkg:golang/example.com/a@v1"},
			{"bom-ref":"b","name":"b","version":"1",
			 "purl":"pkg:golang/example.com/b@v1"}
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
				ToPURL:   "pkg:golang/example.com/b@v1",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// First scan has explicitly supplied relationships.
	first, err := impl.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if first.SBOM == nil {
		t.Fatal("first artifact missing")
	}

	// A different scan must not inherit the first scan's edges.
	req.ScanID = "b4d8ce61-52f1-4f0a-a111-85921315d342"

	second, err := impl.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}

	saved, err := os.ReadFile(filepath.Join(root, second.SBOM.RelativePath))
	if err != nil {
		t.Fatal(err)
	}

	var bom struct {
		Dependencies []json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(saved, &bom); err != nil {
		t.Fatal(err)
	}

	if len(bom.Dependencies) != 0 {
		t.Fatalf("cross-scan dependency leakage: %d entries",
			len(bom.Dependencies))
	}
}
