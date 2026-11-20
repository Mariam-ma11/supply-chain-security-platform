package scanners

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxGoModuleDepth = 4
	maxGoModuleDirs  = 2000
	maxGoManifests   = 16
)

// addWorkspaceGoModDependencyGraph searches the operator-staged workspace for
// bounded, regular go.mod manifests (including backend/go.mod). It does not
// run `go`, execute source code, follow directory symlinks or access network.
// The resulting graph represents only explicitly direct requirements in go.mod.
func addWorkspaceGoModDependencyGraph(raw []byte, workspace string) ([]byte, error) {
	info, err := os.Lstat(workspace)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("invalid SBOM workspace")
	}

	visitedDirs := 0
	manifests := make([]string, 0, 2)
	err = filepath.WalkDir(workspace, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("workspace inspection failed: %w", walkErr)
		}
		if entry.IsDir() {
			if path != workspace {
				name := entry.Name()
				if strings.HasPrefix(name, ".") ||
					name == "vendor" || name == "node_modules" ||
					name == "dist" || name == "build" || name == "testdata" {
					return filepath.SkipDir
				}
			}
			visitedDirs++
			if visitedDirs > maxGoModuleDirs {
				return errors.New("workspace directory limit exceeded")
			}
			rel, err := filepath.Rel(workspace, path)
			if err != nil {
				return err
			}
			if rel != "." && strings.Count(rel, string(filepath.Separator))+1 >= maxGoModuleDepth {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Name() != "go.mod" {
			return nil
		}
		if !entry.Type().IsRegular() {
			return errors.New("unsafe go.mod: expected a regular file")
		}
		manifests = append(manifests, filepath.Dir(path))
		if len(manifests) > maxGoManifests {
			return errors.New("too many Go module manifests")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, moduleDir := range manifests {
		raw, err = addGoModDependencyGraph(raw, moduleDir)
		if err != nil {
			return nil, fmt.Errorf("manifest graph enrichment failed: %w", err)
		}
	}
	return raw, nil
}
