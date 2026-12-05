package m6review

import "testing"

func TestInventory(t *testing.T) {
	cs := []Component{{"golang.org/x/net", "v1.0.0", "pkg:golang/golang.org/x/net@v1.0.0"}, {"golang.org/x/net", "v1.0.0", "pkg:golang/golang.org/x/net@v1.0.0"}, {"/backend/go.mod", "unknown", ""}, {"react", "1.0", "pkg:npm/react@2.0"}, {"other", "1.0", "pkg:npm/react@1.0"}}
	p, x := Inventory(cs)
	if len(p) != 1 || x != 3 || p[0].Ecosystem != "go" {
		t.Fatalf("%+v %d", p, x)
	}
}
func TestCoverageUnknown(t *testing.T) {
	c, e := Summarize([]PackageRisk{{"a", nil, 1}})
	if e != nil || c.MaxScore != nil || c.Unassessed != 1 {
		t.Fatal(c, e)
	}
}
func TestCoverageScored(t *testing.T) {
	s := 25
	z := 0
	c, e := Summarize([]PackageRisk{{"a", &s, 1}, {"b", nil, 2}, {"c", &z, 3}})
	if e != nil || c.Scored != 2 || c.Unassessed != 1 || *c.MaxScore != 25 {
		t.Fatal(c, e)
	}
}
func TestReject(t *testing.T) {
	s := 101
	for _, r := range [][]PackageRisk{{{"a", &s, 1}}, {{"a", nil, 1}, {"a", nil, 2}}, {{"a", nil, 2}}} {
		if _, e := Summarize(r); e == nil {
			t.Fatal("invalid accepted")
		}
	}
}
