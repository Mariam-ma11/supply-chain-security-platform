package dependencyinventory

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func write(t *testing.T, dir, rel, data string) {
	t.Helper()
	target := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestGoDirectIndirectAndWarnings(t *testing.T) {
	root := t.TempDir()
	write(t, root, "backend/go.mod", `module example.com/demo

go 1.23
require (
 example.org/direct v1.2.3
 example.org/indirect v0.4.0 // indirect
)
require example.org/another v2.3.0 // indirect
replace example.org/direct => ../local
`)
	write(t, root, "backend/go.sum", "example.org/not-a-dependency v9.0.0 h1:hash\n")
	report, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	if report.Summary.Total != 3 || report.Summary.Direct != 1 || report.Summary.Transitive != 2 {
		t.Fatalf("wrong summary: %+v", report.Summary)
	}
	for _, d := range report.Dependencies {
		if d.Name == "example.org/not-a-dependency" {
			t.Fatal("go.sum is not an installed dependency graph")
		}
	}
	if len(report.Warnings) < 2 {
		t.Fatalf("missing limitations: %+v", report.Warnings)
	}
}

func TestNPMDirectTransitiveNestedAndWorkspace(t *testing.T) {
	root := t.TempDir()
	write(t, root, "web/package-lock.json", `{
"name":"demo", "lockfileVersion":3,
"packages":{
 "":{"name":"demo","version":"1.0.0","dependencies":{"react":"^18.0.0","@scope/pkg":"1.1.0"}},
 "node_modules/react":{"version":"18.3.1"},
 "node_modules/@scope/pkg":{"version":"1.1.0"},
 "node_modules/loose":{"version":"2.0.0"},
 "node_modules/react/node_modules/loose":{"version":"1.0.0"},
 "packages/local":{"name":"local","version":"1.0.0"},
 "node_modules/local":{"resolved":"packages/local","link":true}
}}
`)
	report, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	if report.Summary.Total != 4 || report.Summary.Direct != 2 || report.Summary.Transitive != 2 {
		t.Fatalf("unexpected npm counts: %+v", report.Summary)
	}
	var nested bool
	for _, d := range report.Dependencies {
		if d.InstallPath == "node_modules/react/node_modules/loose" {
			nested = true
			if d.Relationship != "transitive" {
				t.Fatal("nested resolution must be transitive")
			}
		}
	}
	if !nested {
		t.Fatal("nested dependency missing")
	}
}

func TestNPMMissingRootIsUnknown(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package-lock.json", `{"lockfileVersion":2,"packages":{"node_modules/a":{"version":"1.0.0"}}}`)
	r, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	if r.Summary.Unknown != 1 || r.Summary.Direct != 0 {
		t.Fatalf("must not invent direct relationship: %+v", r.Summary)
	}
}

func TestUnsupportedAndInvalidLock(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package-lock.json", `{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0"}}}`)
	_, err := Analyze(root)
	if err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("expected explicit lock v1 error, got %v", err)
	}
}

func TestIgnoreGeneratedDirsAndSymlinks(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module example.com/ok\nrequire example.com/ok v1.0.0\n")
	write(t, root, "node_modules/bad/go.mod", "module example.com/bad\nrequire example.com/bad v2.0.0\n")
	write(t, root, ".git/malicious/go.mod", "require example.com/bad v2.0.0\n")
	other := t.TempDir()
	write(t, other, "go.mod", "require example.com/escaped v1.0.0\n")
	if err := os.Symlink(filepath.Join(other, "go.mod"), filepath.Join(root, "external.go.mod")); err != nil {
		t.Fatal(err)
	}
	report, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	if report.Summary.Total != 1 || !reflect.DeepEqual(report.Manifests, []string{"go.mod"}) {
		t.Fatalf("expected only safe go.mod: %+v", report)
	}
}

func TestStableOutputAndMalformedGo(t *testing.T) {
	root := t.TempDir()
	write(t, root, "b/go.mod", "module b\nrequire z.io/z v1.0.0\n")
	write(t, root, "a/go.mod", "module a\nrequire a.io/a v1.0.0 // indirect\n")
	a, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatal("inventory is not deterministic")
	}
	write(t, root, "a/go.mod", "module a\nrequire (\nnot-enough-fields\n)\n")
	_, err = Analyze(root)
	if err == nil || !strings.Contains(err.Error(), "invalid require") {
		t.Fatalf("expected invalid require, got %v", err)
	}
}

func TestAbsoluteWorkspaceRequired(t *testing.T) {
	_, err := Analyze(".")
	if err == nil {
		t.Fatal("relative workspace should be rejected")
	}
	root := t.TempDir()
	target := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(root, target); err != nil {
		t.Fatal(err)
	}
	_, err = Analyze(target)
	if err == nil {
		t.Fatal("symlink root should be rejected")
	}
}

func TestNoManifestMakesWarning(t *testing.T) {
	r, err := Analyze(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if r.Summary.Total != 0 || len(r.Warnings) == 0 {
		t.Fatalf("unexpected empty result: %+v", r)
	}
}
