package scanners

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"scanova/backend/pkg/scannercontract"
	"testing"
)

func TestM3ManifestAutomaticGraphAndIsolation(t *testing.T) {
	req, artifacts := setup(t)
	req.ScannerType = scannercontract.SBOM
	manifest := "module example.com/app\nrequire (\nexample.com/lib v1.2.3\nexample.com/indirect v4.5.6 // indirect\n)\n"
	if err := os.WriteFile(filepath.Join(req.WorkspacePath, "go.mod"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	syftJSON := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"bom-ref":"workspace","type":"file","name":"."}},"components":[{"bom-ref":"lib","type":"library","name":"example.com/lib","version":"v1.2.3","purl":"pkg:golang/example.com/lib@v1.2.3"},{"bom-ref":"indirect","type":"library","name":"example.com/indirect","version":"v4.5.6","purl":"pkg:golang/example.com/indirect@v4.5.6"}]}`)
	impl, err := New(scannercontract.SBOM, Config{Runner: &fakeRunner{data: syftJSON}, ArtifactsDir: artifacts})
	if err != nil {
		t.Fatal(err)
	}
	result, err := impl.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if result.SBOM == nil {
		t.Fatal("no SBOM artifact")
	}
	saved, err := os.ReadFile(filepath.Join(artifacts, result.SBOM.RelativePath))
	if err != nil {
		t.Fatal(err)
	}
	var bom struct {
		Components []struct {
			Ref  string `json:"bom-ref"`
			PURL string `json:"purl"`
		} `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(saved, &bom); err != nil {
		t.Fatal(err)
	}
	root := ""
	for _, c := range bom.Components {
		if c.PURL == "pkg:golang/example.com/app" {
			root = c.Ref
		}
	}
	if root == "" || len(bom.Dependencies) != 1 {
		t.Fatalf("automatic graph missing: %+v", bom.Dependencies)
	}
	dep := bom.Dependencies[0]
	if dep.Ref != root || len(dep.DependsOn) != 1 || dep.DependsOn[0] != "lib" {
		t.Fatalf("unexpected graph: %+v", dep)
	}
	t.Logf("automatic manifest graph: %d direct edge(s)", len(dep.DependsOn))

	second := req
	second.ScanID = "b4d8ce61-52f1-4f0a-a111-85921315d342"
	second.WorkspacePath = filepath.Join(t.TempDir(), "other")
	if err := os.MkdirAll(filepath.Join(second.WorkspacePath, ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(second.WorkspacePath, "go.mod"), []byte("module example.com/other\n"), 0600); err != nil {
		t.Fatal(err)
	}
	result2, err := impl.Run(context.Background(), second)
	if err != nil {
		t.Fatal(err)
	}
	saved2, err := os.ReadFile(filepath.Join(artifacts, result2.SBOM.RelativePath))
	if err != nil {
		t.Fatal(err)
	}
	var other struct {
		Dependencies []json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(saved2, &other); err != nil {
		t.Fatal(err)
	}
	if len(other.Dependencies) != 0 {
		t.Fatal("cross-workspace graph leakage")
	}
}

func TestM3ManifestSafeFallbacks(t *testing.T) {
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`)
	got, err := addGoModDependencyGraph(raw, t.TempDir())
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("no-manifest behavior: %v", err)
	}
	dir := t.TempDir()
	mod := "module example.com/main\nrequire example.com/a v1.0.0\nreplace example.com/a => ../a\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0600); err != nil {
		t.Fatal(err)
	}
	got, err = addGoModDependencyGraph(raw, dir)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("replace directive should skip enrichment: %v", err)
	}
}
