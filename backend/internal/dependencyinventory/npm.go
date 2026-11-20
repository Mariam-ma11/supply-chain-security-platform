package dependencyinventory

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type npmPackage struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Link                 bool              `json:"link"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

type npmLock struct {
	LockfileVersion int                   `json:"lockfileVersion"`
	Packages        map[string]npmPackage `json:"packages"`
}

// npm packages[].name is optional in v2/v3. The lock's path acts as evidence
// of where a resolved package occurs, while the root entry declares direct deps.
func parseNPMLock(raw []byte, manifest string) ([]Dependency, []string, error) {
	var lock npmLock
	if err := json.Unmarshal(raw, &lock); err != nil {
		return nil, nil, fmt.Errorf("invalid npm lock JSON: %w", err)
	}
	if lock.LockfileVersion != 2 && lock.LockfileVersion != 3 {
		return nil, nil, fmt.Errorf("unsupported npm lockfileVersion %d (requires v2 or v3)", lock.LockfileVersion)
	}
	if lock.Packages == nil {
		return nil, nil, errors.New("missing packages object")
	}
	root, rootExists := lock.Packages[""]
	directNames := map[string]bool{}
	for _, depMap := range []map[string]string{root.Dependencies, root.DevDependencies, root.OptionalDependencies, root.PeerDependencies} {
		for name := range depMap {
			directNames[name] = true
		}
	}
	deps := []Dependency{}
	warnings := []string{}
	if !rootExists {
		warnings = append(warnings, "root packages entry missing: direct/transitive cannot be proven; marking unknown")
	}
	for packagePath, p := range lock.Packages {
		if packagePath == "" || p.Link {
			continue
		} // root and local workspace symlinks not third-party versions
		if !strings.Contains(packagePath, "node_modules/") {
			continue
		}
		name := npmNameFromPath(packagePath)
		if p.Name != "" {
			name = p.Name
		}
		if name == "" {
			continue
		}
		rel := "unknown"
		why := "npm lock entry without root dependency metadata"
		if rootExists {
			rel = "transitive"
			why = "npm resolved lockfile package not declared in root dependencies"
			// Only top-level installs whose name appears in root requirements
			// are confidently direct. Nested copies can be different versions.
			if strings.HasPrefix(packagePath, "node_modules/") && !strings.Contains(strings.TrimPrefix(packagePath, "node_modules/"), "/node_modules/") &&
				(directNames[name] || directNames[npmNameFromPath(packagePath)]) {
				rel = "direct"
				why = "declared in root npm dependencies (matched top-level lock entry)"
			}
		}
		deps = append(deps, Dependency{Ecosystem: "npm", Name: name, Version: p.Version, Relationship: rel, Manifest: manifest, Source: "npm-lock-v2-v3", Evidence: why, InstallPath: packagePath})
	}
	if len(deps) == 0 && len(directNames) > 0 {
		warnings = append(warnings, "root declares dependencies but no resolved node_modules entries found")
	}
	warnings = append(warnings, "npm classification is based on the root package lock and install paths; workspace package direct dependencies may require separate analysis")
	return deps, warnings, nil
}

func npmNameFromPath(path string) string {
	const part = "node_modules/"
	at := strings.LastIndex(path, part)
	if at == -1 {
		return ""
	}
	return strings.TrimSuffix(path[at+len(part):], "/")
}
