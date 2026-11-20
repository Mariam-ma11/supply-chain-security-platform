package maliciouspackage

import (
	"reflect"
	"strings"
	"testing"
)

func examplePolicy() Policy {
	return Policy{
		TrustedPackages: map[string][]string{
			"npm":  {"react", "@acme/auth-client"},
			"pypi": {"requests", "my-package"},
		},
		InternalPackages:   map[string][]string{"npm": {"@acme/private-lib"}},
		ApprovedRegistries: map[string][]string{"npm": {"https://registry.internal.example/npm"}},
	}
}

func TestM6Task1DetectTyposquattingAndSwappedLetters(t *testing.T) {
	packages := []Package{
		{Ecosystem: "npm", Name: "raect", Version: "1.0"},
		{Ecosystem: "npm", Name: "@acme/auth-clinet", Version: "2.0"},
		{Ecosystem: "pypi", Name: "requeests", Version: "0.1"},
	}
	got, err := Detect(packages, examplePolicy())
	if err != nil || len(got) != 3 {
		t.Fatalf("findings=%+v err=%v", got, err)
	}
	for _, f := range got {
		if f.RuleID != RuleTyposquatting || f.ReviewStatus != NeedsReview || len(f.ID) != 64 || f.MatchedName == "" {
			t.Fatalf("invalid review candidate: %+v", f)
		}
	}
	t.Log("PASS: detected single-edit/transposition candidates across npm and PyPI; no malware verdict issued")
}

func TestM6Task1DetectDependencyConfusionWithExactRegistryHost(t *testing.T) {
	p := examplePolicy()
	packages := []Package{
		{Ecosystem: "npm", Name: "@acme/private-lib", Version: "1.2", RegistryURL: "https://registry.npmjs.org"},
		{Ecosystem: "npm", Name: "@acme/private-lib", Version: "1.2", RegistryURL: "https://registry.internal.example.evil.test/npm"},
		{Ecosystem: "npm", Name: "@acme/private-lib", Version: "1.2", RegistryURL: "https://registry.internal.example/npm-evil"},
	}
	got, err := Detect(packages, p)
	if err != nil || len(got) != 3 {
		t.Fatalf("findings=%+v err=%v", got, err)
	}
	for _, f := range got {
		if f.RuleID != RuleDependencyConfusion {
			t.Fatalf("wrong rule: %+v", f)
		}
	}
	t.Log("PASS: external registry, lookalike hostname and path-prefix spoof all flagged")
}

func TestM6Task1LegitimatePackagesAndUnknownMetadataNotFlagged(t *testing.T) {
	packages := []Package{
		{Ecosystem: "npm", Name: "react", Version: "18"},
		{Ecosystem: "pypi", Name: "Requests", Version: "2"},
		{Ecosystem: "pypi", Name: "my_package", Version: "1"}, // PEP 503 equivalent
		{Ecosystem: "npm", Name: "@acme/private-lib", RegistryURL: "https://registry.internal.example/npm/team"},
		{Ecosystem: "npm", Name: "@acme/private-lib"},      // unknown source: not assumed malicious
		{Ecosystem: "npm", Name: "requests", Version: "1"}, // different ecosystem
	}
	got, err := Detect(packages, examplePolicy())
	if err != nil || len(got) != 0 {
		t.Fatalf("false positive findings=%+v err=%v", got, err)
	}
	t.Log("PASS: exact names, PyPI aliases, approved/unknown registries and different ecosystems not flagged")
}

func TestM6Task1DeterministicOutputAndDeduplication(t *testing.T) {
	items := []Package{{Ecosystem: "npm", Name: "raect", Version: "1"}, {Ecosystem: "pypi", Name: "requeests", Version: "1"}}
	a, err := Detect(append(append([]Package{}, items...), items...), examplePolicy())
	if err != nil {
		t.Fatal(err)
	}
	b, err := Detect([]Package{items[1], items[0]}, examplePolicy())
	if err != nil || len(a) != 2 || !reflect.DeepEqual(a, b) {
		t.Fatalf("nondeterministic results: a=%+v b=%+v err=%v", a, b, err)
	}
	t.Log("PASS: stable fingerprint IDs, deduplicated findings and sorted deterministic output")
}

func TestM6Task1BadConfigurationFailsClosed(t *testing.T) {
	cases := []struct {
		name     string
		policy   Policy
		packages []Package
	}{
		{"no approved registries", Policy{InternalPackages: map[string][]string{"npm": {"@acme/private-lib"}}}, nil},
		{"invalid allowed registry", Policy{ApprovedRegistries: map[string][]string{"npm": {"not-a-url"}}}, nil},
		{"invalid inventory URL", examplePolicy(), []Package{{Ecosystem: "npm", Name: "react", RegistryURL: "https://user:password@registry.example"}}},
		{"invalid inventory name", examplePolicy(), []Package{{Ecosystem: "npm", Name: "bad name"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Detect(tc.packages, tc.policy); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	t.Log("PASS: unsafe or incomplete policy/metadata rejected rather than silently trusted")
}

func TestM6Task1OneEditSemantics(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"reacct", "react", true}, {"raect", "react", true}, {"reac", "react", true},
		{"react", "react", false}, {"rxxct", "react", false}, {"rct", "react", false},
	}
	for _, tc := range cases {
		if got := oneEditOrTranspose(tc.a, tc.b); got != tc.want {
			t.Errorf("%q %q got %v want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestM6Task1NeverLabelsConfirmedMalware(t *testing.T) {
	findings, err := Detect([]Package{{Ecosystem: "npm", Name: "raect"}}, examplePolicy())
	if err != nil || len(findings) != 1 {
		t.Fatalf("%+v %v", findings, err)
	}
	f := findings[0]
	if strings.Contains(strings.ToLower(f.Explanation), "confirmed malicious") || f.ReviewStatus != NeedsReview {
		t.Fatalf("overclaimed maliciousness: %+v", f)
	}
}
