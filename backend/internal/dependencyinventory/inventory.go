// Package dependencyinventory builds a read-only, static inventory of
// declared and lockfile-resolved dependencies in a trusted local workspace.
// It never executes project code, downloads packages, or contacts registries.
package dependencyinventory

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Dependency is an inventory record; it is NOT a vulnerability finding.
type Dependency struct {
	Ecosystem    string `json:"ecosystem"`
	Name         string `json:"name"`
	Version      string `json:"version,omitempty"`
	Relationship string `json:"relationship"`           // direct, transitive, or unknown
	Manifest     string `json:"manifest"`               // workspace-relative path
	Source       string `json:"source"`                 // source format
	Evidence     string `json:"evidence"`               // why this classification was assigned
	InstallPath  string `json:"install_path,omitempty"` // npm lock package key
}

type Summary struct {
	Total      int `json:"total"`
	Direct     int `json:"direct"`
	Transitive int `json:"transitive"`
	Unknown    int `json:"unknown"`
}

type Report struct {
	SchemaVersion string       `json:"schema_version"`
	Summary       Summary      `json:"summary"`
	Manifests     []string     `json:"manifests"`
	Dependencies  []Dependency `json:"dependencies"`
	Warnings      []string     `json:"warnings"`
}

var skippedDirs = map[string]bool{
	".git": true, "node_modules": true, ".venv": true, "venv": true,
	"vendor": true, "dist": true, "build": true, ".next": true,
	".tox": true, "__pycache__": true, ".yarn": true,
}

const maxFileBytes int64 = 20 << 20
const maxManifests = 500

// Analyze inventories a trusted, operator-supplied absolute directory. No
// repository clone, network access, command execution, or filesystem writes.
func Analyze(root string) (Report, error) {
	report := Report{SchemaVersion: "m2.1-v1", Manifests: []string{}, Dependencies: []Dependency{}, Warnings: []string{}}
	if !filepath.IsAbs(root) {
		return report, errors.New("workspace must be an absolute directory")
	}
	root = filepath.Clean(root)
	info, err := os.Lstat(root)
	if err != nil {
		return report, fmt.Errorf("workspace: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return report, errors.New("workspace must be a real directory, not a symlink")
	}

	// Prefer npm-shrinkwrap.json when both lockfiles are present in one folder.
	var selected []string
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path != root && skippedDirs[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		} // symlinks/special files ignored
		switch entry.Name() {
		case "go.mod", "package-lock.json", "npm-shrinkwrap.json":
			selected = append(selected, path)
			if len(selected) > maxManifests {
				return fmt.Errorf("too many manifests (limit %d)", maxManifests)
			}
		}
		return nil
	})
	if err != nil {
		return report, fmt.Errorf("discover manifests: %w", err)
	}
	sort.Strings(selected)

	selectedSet := map[string]bool{}
	for _, file := range selected {
		selectedSet[file] = true
	}
	for _, path := range selected {
		if filepath.Base(path) == "package-lock.json" && selectedSet[filepath.Join(filepath.Dir(path), "npm-shrinkwrap.json")] {
			continue
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return report, err
		}
		rel = filepath.ToSlash(rel)
		content, err := readBounded(path)
		if err != nil {
			return report, fmt.Errorf("read %s: %w", rel, err)
		}
		var deps []Dependency
		var warns []string
		switch filepath.Base(path) {
		case "go.mod":
			deps, warns, err = parseGoMod(content, rel)
		case "package-lock.json", "npm-shrinkwrap.json":
			deps, warns, err = parseNPMLock(content, rel)
		}
		if err != nil {
			return report, fmt.Errorf("parse %s: %w", rel, err)
		}
		report.Manifests = append(report.Manifests, rel)
		report.Dependencies = append(report.Dependencies, deps...)
		for _, w := range warns {
			report.Warnings = append(report.Warnings, rel+": "+w)
		}
	}
	if len(report.Manifests) == 0 {
		report.Warnings = append(report.Warnings, "no supported manifests found; supported: go.mod, npm package-lock v2/v3, npm-shrinkwrap v2/v3")
	}
	// Deterministic output, suitable for reviewing diffs and consuming in M2.2.
	sort.Slice(report.Dependencies, func(i, j int) bool {
		a, b := report.Dependencies[i], report.Dependencies[j]
		ka := strings.Join([]string{a.Ecosystem, a.Manifest, a.Name, a.Version, a.InstallPath, a.Relationship}, "\x00")
		kb := strings.Join([]string{b.Ecosystem, b.Manifest, b.Name, b.Version, b.InstallPath, b.Relationship}, "\x00")
		return ka < kb
	})
	sort.Strings(report.Warnings)
	for _, dep := range report.Dependencies {
		report.Summary.Total++
		switch dep.Relationship {
		case "direct":
			report.Summary.Direct++
		case "transitive":
			report.Summary.Transitive++
		default:
			report.Summary.Unknown++
		}
	}
	return report, nil
}

func readBounded(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if info.Size() > maxFileBytes {
		return nil, fmt.Errorf("manifest exceeds %d bytes", maxFileBytes)
	}
	return os.ReadFile(path)
}
