package m2reconcile

import "testing"

func TestMatch(t *testing.T) {
	fs := []Finding{{ID: "1", Advisory: "GO-TEST", Name: "x/lib", Version: "1.2.3", Severity: "UNKNOWN"}, {ID: "2", Advisory: "CVE-TEST", Name: "x/lib", Version: "2", Severity: "HIGH", PURL: "pkg:golang/x/lib@v2"}, {ID: "3", Advisory: "A", Name: "other", Version: "1", Severity: "LOW"}, {ID: "4", Advisory: "B", Name: "both", Version: "1", Severity: "MEDIUM"}}
	cs := []Component{{"a", "x/lib", "v1.2.3", "pkg:golang/x/lib@v1.2.3"}, {"b", "x/lib", "v2", "pkg:golang/x/lib@v2"}, {"c", "both", "1", "pkg:npm/both@1"}, {"d", "both", "1", "pkg:pypi/both@1"}}
	got, e := Match(fs, cs)
	if e != nil {
		t.Fatal(e)
	}
	want := []string{"name-version-candidate", "exact-purl", "unmatched", "ambiguous"}
	for i, l := range got {
		if l.Status != want[i] {
			t.Fatalf("%d: %s", i, l.Status)
		}
	}
	if got[0].ComponentID != "a" || got[1].ComponentID != "b" || got[3].ComponentID != "" {
		t.Fatal("incorrect mapping")
	}
}
func TestReject(t *testing.T) {
	f := Finding{ID: "1", Advisory: "A", Name: "x", Version: "1", Severity: "high"}
	if ValidateFindings([]Finding{f, f}) == nil {
		t.Fatal("accepted duplicate")
	}
	f.Severity = "invented"
	if ValidateFindings([]Finding{f}) == nil {
		t.Fatal("accepted invalid severity")
	}
	f.Severity = "unknown"
	f.Advisory = ""
	if ValidateFindings([]Finding{f}) == nil {
		t.Fatal("accepted missing advisory")
	}
}
func TestPURLNoFallback(t *testing.T) {
	f := Finding{ID: "1", Advisory: "A", Name: "x", Version: "1", Severity: "high", PURL: "pkg:pypi/x@1"}
	got, e := Match([]Finding{f}, []Component{{"c", "x", "1", "pkg:npm/x@1"}})
	if e != nil || got[0].Status != "unmatched" {
		t.Fatal("cross-ecosystem fallback")
	}
}
func TestNonGoVersion(t *testing.T) {
	f := Finding{ID: "1", Advisory: "A", Name: "x", Version: "1", Severity: "high"}
	got, e := Match([]Finding{f}, []Component{{"c", "x", "v1", "pkg:npm/x@v1"}})
	if e != nil || got[0].Status != "unmatched" {
		t.Fatal("incorrect version normalization")
	}
}
