package scanners

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestM3NestedGoModDiscovery(t *testing.T) {
	workspace := t.TempDir()
	backend := filepath.Join(workspace, "backend")
	if err := os.Mkdir(backend, 0700); err != nil {
		t.Fatal(err)
	}
	content := []byte("module example.com/backend\nrequire (\nexample.com/direct v1.2.3\nexample.com/indirect v4.5.6 // indirect\n)\n")
	if err := os.WriteFile(filepath.Join(backend, "go.mod"), content, 0600); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"direct-ref","type":"library","name":"example.com/direct","version":"v1.2.3","purl":"pkg:golang/example.com/direct@v1.2.3"},{"bom-ref":"indirect-ref","type":"library","name":"example.com/indirect","version":"v4.5.6","purl":"pkg:golang/example.com/indirect@v4.5.6"}]}`)
	output, err := addWorkspaceGoModDependencyGraph(raw, workspace)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components []struct {
			Ref  string `json:"bom-ref"`
			PURL string `json:"purl"`
		} `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(output, &doc); err != nil {
		t.Fatal(err)
	}
	var rootRef string
	for _, c := range doc.Components {
		if c.PURL == "pkg:golang/example.com/backend" {
			rootRef = c.Ref
		}
	}
	if rootRef == "" || len(doc.Dependencies) != 1 || doc.Dependencies[0].Ref != rootRef || len(doc.Dependencies[0].DependsOn) != 1 || doc.Dependencies[0].DependsOn[0] != "direct-ref" {
		t.Fatalf("nested root/direct graph incorrect: %+v", doc.Dependencies)
	}
	t.Log("nested backend/go.mod: 1 correct direct dependency edge")
}

func TestM3NestedGoModWorkspaceIsolation(t *testing.T) {
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"a","type":"library","name":"example.com/a","version":"v1","purl":"pkg:golang/example.com/a@v1"},{"bom-ref":"b","type":"library","name":"example.com/b","version":"v1","purl":"pkg:golang/example.com/b@v1"}]}`)
	for _, tc := range []struct{ name, dep, want string }{
		{"first", "example.com/a", "a"},
		{"second", "example.com/b", "b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workspace := t.TempDir()
			backend := filepath.Join(workspace, "backend")
			if err := os.Mkdir(backend, 0700); err != nil {
				t.Fatal(err)
			}
			manifest := []byte("module example.com/" + tc.name + "\nrequire " + tc.dep + " v1\n")
			if err := os.WriteFile(filepath.Join(backend, "go.mod"), manifest, 0600); err != nil {
				t.Fatal(err)
			}
			output, err := addWorkspaceGoModDependencyGraph(raw, workspace)
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Dependencies []struct {
					DependsOn []string `json:"dependsOn"`
				} `json:"dependencies"`
			}
			if err := json.Unmarshal(output, &doc); err != nil {
				t.Fatal(err)
			}
			if len(doc.Dependencies) != 1 || len(doc.Dependencies[0].DependsOn) != 1 || doc.Dependencies[0].DependsOn[0] != tc.want {
				t.Fatalf("incorrect or leaked relationship: %+v", doc.Dependencies)
			}
		})
	}
}

func TestM3NestedGoModIgnoresUntrustedDirectories(t *testing.T) {
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`)
	workspace := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "go.mod"), []byte("module example.com/outside\nrequire example.com/a v1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(workspace, "linked")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	vendor := filepath.Join(workspace, "vendor")
	if err := os.Mkdir(vendor, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vendor, "go.mod"), []byte("module example.com/vendor\n"), 0600); err != nil {
		t.Fatal(err)
	}
	output, err := addWorkspaceGoModDependencyGraph(raw, workspace)
	if err != nil || !bytes.Equal(output, raw) {
		t.Fatalf("ignored directories affected SBOM: %v", err)
	}
}
