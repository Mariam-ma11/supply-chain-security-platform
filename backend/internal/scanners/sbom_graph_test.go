package scanners

import (
	"encoding/json"
	"testing"
)

func TestAddSBOMDependencies(t *testing.T) {
	raw := []byte(`{
		"bomFormat":"CycloneDX",
		"specVersion":"1.6",
		"components":[
			{"bom-ref":"ref-a","purl":"pkg:golang/example.com/a@v1.0.0"},
			{"bom-ref":"ref-b","purl":"pkg:golang/example.com/b@v2.0.0"},
			{"bom-ref":"ref-c","purl":"pkg:golang/example.com/c@v3.0.0"}
		],
		"dependencies":[
			{"ref":"ref-b","dependsOn":["ref-c"]}
		]
	}`)

	edges := []moduleEdge{
		{"pkg:golang/example.com/a@v1.0.0", "pkg:golang/example.com/b@v2.0.0"},
		{"pkg:golang/example.com/a@v1.0.0", "pkg:golang/example.com/b@v2.0.0"},
		{"pkg:golang/example.com/missing@v1.0.0", "pkg:golang/example.com/b@v2.0.0"},
	}

	out, err := addSBOMDependencies(raw, edges)
	if err != nil {
		t.Fatal(err)
	}

	var result struct {
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(out, &result); err != nil {
		t.Fatal(err)
	}

	got := make(map[string][]string)
	for _, dep := range result.Dependencies {
		got[dep.Ref] = dep.DependsOn
	}

	if len(got["ref-a"]) != 1 || got["ref-a"][0] != "ref-b" {
		t.Fatalf("incorrect generated dependencies: %+v", got)
	}
	if len(got["ref-b"]) != 1 || got["ref-b"][0] != "ref-c" {
		t.Fatalf("existing dependencies lost: %+v", got)
	}
	if len(got) != 2 {
		t.Fatalf("unexpected dependency entries: %+v", got)
	}
}

func TestAddSBOMDependenciesHandlesDuplicatePURL(t *testing.T) {
	raw := []byte(`{
		"bomFormat":"CycloneDX",
		"specVersion":"1.6",
		"components":[
			{"bom-ref":"z-ref","name":"example.com/lib","version":"v1","purl":"pkg:golang/example.com/lib@v1"},
			{"bom-ref":"a-ref","name":"example.com/lib","version":"v1","purl":"pkg:golang/example.com/lib@v1"},
			{"bom-ref":"target","name":"example.com/dep","version":"v2","purl":"pkg:golang/example.com/dep@v2"}
		]
	}`)
	edges := []moduleEdge{{
		FromPURL: "pkg:golang/example.com/lib@v1",
		ToPURL:   "pkg:golang/example.com/dep@v2",
	}}
	out, err := addSBOMDependencies(raw, edges)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Components   []json.RawMessage `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(out, &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Components) != 3 {
		t.Fatalf("source components were lost: %d", len(result.Components))
	}
	if len(result.Dependencies) != 1 || result.Dependencies[0].Ref != "a-ref" ||
		len(result.Dependencies[0].DependsOn) != 1 || result.Dependencies[0].DependsOn[0] != "target" {
		t.Fatalf("wrong canonical dependency mapping: %+v", result.Dependencies)
	}
}

func TestAddSBOMDependenciesRejectsInvalidJSON(t *testing.T) {
	if _, err := addSBOMDependencies([]byte("{invalid"), nil); err == nil {
		t.Fatal("expected invalid JSON error")
	}
}

func TestAddSBOMDependenciesRejectsDanglingReferences(t *testing.T) {
	raw := []byte(`{
		"bomFormat":"CycloneDX",
		"specVersion":"1.6",
		"components":[
			{
				"bom-ref":"ref-a",
				"purl":"pkg:golang/example.com/a@v1.0.0"
			}
		],
		"dependencies":[
			{
				"ref":"ref-a",
				"dependsOn":["missing-ref"]
			}
		]
	}`)

	_, err := addSBOMDependencies(raw, nil)
	if err == nil {
		t.Fatal("expected dangling dependency reference error")
	}
}
