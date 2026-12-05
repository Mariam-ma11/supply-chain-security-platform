package sbomcheck

import "testing"

const fixture = `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"bom-ref":"root"}},"components":[{"bom-ref":"a","purl":"pkg:golang/a@v1"},{"bom-ref":"b","purl":"pkg:golang/b@v1"},{"bom-ref":"c","purl":"pkg:golang/b@v1"}],"dependencies":[{"ref":"root","dependsOn":["a","a"]},{"ref":"a","dependsOn":["b"]},{"ref":"b","dependsOn":["root"]}]}`

func TestGraph(t *testing.T) {
	_, s, e := Inspect([]byte(fixture), "")
	if e != nil || s.Components != 3 || s.UniquePURLs != 2 || s.Edges != 3 || s.Direct != 1 || s.Transitive != 1 || s.TransitiveRefs[0] != "b" {
		t.Fatalf("bad graph: %+v %v", s, e)
	}
}
func TestReject(t *testing.T) {
	for _, raw := range []string{`{`, `{"bomFormat":"SPDX"}`, `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"a"},{"bom-ref":"a"}]}`, `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"a"}],"dependencies":[{"ref":"a","dependsOn":["missing"]}]}`, `{"bomFormat":"CycloneDX","specVersion":"1.6","dependencies":[{"ref":"missing"}]}`} {
		if _, _, e := Inspect([]byte(raw), ""); e == nil {
			t.Fatal("accepted invalid document")
		}
	}
}
func TestMissingRoot(t *testing.T) {
	_, s, e := Inspect([]byte(fixture), "pkg:unknown/missing")
	if e != nil || s.Root != "" || s.Direct != 0 || s.Transitive != 0 {
		t.Fatal("invented root")
	}
}
func TestLegacyUnlinked(t *testing.T) {
	_, s, e := Inspect([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"name":"legacy","version":"1"}]}`), "")
	if e != nil || s.Components != 1 {
		t.Fatal("unlinked legacy component rejected")
	}
}
