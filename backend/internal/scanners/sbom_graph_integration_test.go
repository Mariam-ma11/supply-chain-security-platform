package scanners

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestM3GraphAndPersistenceIntegration(t *testing.T) {
	raw := []byte(`{
		"bomFormat":"CycloneDX",
		"specVersion":"1.6",
		"components":[
			{
				"bom-ref":"component-a",
				"name":"example.com/a",
				"version":"v1.0.0",
				"purl":"pkg:golang/example.com/a@v1.0.0"
			},
			{
				"bom-ref":"component-b",
				"name":"example.com/b",
				"version":"v2.0.0",
				"purl":"pkg:golang/example.com/b@v2.0.0"
			}
		]
	}`)

	edges := []moduleEdge{
		{
			FromPURL: "pkg:golang/example.com/a@v1.0.0",
			ToPURL:   "pkg:golang/example.com/b@v2.0.0",
		},
	}

	enriched, err := addSBOMDependencies(raw, edges)
	if err != nil {
		t.Fatal(err)
	}

	scanID := "723693c6-f8cc-4f18-8bf6-5366983f2540"
	root := t.TempDir()

	components, artifact, err := parseAndSaveSBOM(
		enriched, root, scanID,
	)
	if err != nil {
		t.Fatal(err)
	}

	savedPath := filepath.Join(root, artifact.RelativePath)
	saved, err := os.ReadFile(savedPath)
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

	if len(components) != 2 {
		t.Fatalf("expected 2 components, got %d", len(components))
	}

	if len(bom.Dependencies) != 1 ||
		bom.Dependencies[0].Ref != "component-a" ||
		len(bom.Dependencies[0].DependsOn) != 1 ||
		bom.Dependencies[0].DependsOn[0] != "component-b" {
		t.Fatalf("incorrect saved graph: %+v", bom.Dependencies)
	}

	info, err := os.Stat(savedPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("incorrect permissions: %04o", info.Mode().Perm())
	}
}
