package dependencyinventory

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"
)

// parseGoMod reads the Go module's declared requirements only. `// indirect`
// means "indirect according to go.mod", not a complete proven import graph.
// go.sum deliberately is not treated as an installed dependency list.
func parseGoMod(raw []byte, manifest string) ([]Dependency, []string, error) {
	deps := []Dependency{}
	warnings := []string{}
	seen := map[string]bool{}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	inRequire := false
	inOtherBlock := false
	sawReplace := false
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if inOtherBlock {
			if line == ")" {
				inOtherBlock = false
			}
			continue
		}
		if inRequire && line == ")" {
			inRequire = false
			continue
		}
		if strings.HasPrefix(line, "replace ") || line == "replace(" || strings.HasPrefix(line, "replace(") || strings.HasPrefix(line, "replace (") {
			sawReplace = true
			if strings.HasSuffix(line, "(") {
				inOtherBlock = true
			}
			continue
		}
		if strings.HasPrefix(line, "exclude (") || strings.HasPrefix(line, "retract (") || strings.HasPrefix(line, "exclude(") || strings.HasPrefix(line, "retract(") {
			inOtherBlock = true
			continue
		}
		if line == "require (" || line == "require(" {
			inRequire = true
			continue
		}
		var entry string
		if inRequire {
			entry = line
		} else if strings.HasPrefix(line, "require ") {
			entry = strings.TrimSpace(strings.TrimPrefix(line, "require "))
		} else {
			continue
		}
		parts := strings.SplitN(entry, "//", 2)
		fields := strings.Fields(parts[0])
		if len(fields) != 2 {
			return nil, nil, fmt.Errorf("line %d: invalid require statement", lineNumber)
		}
		name, version := fields[0], fields[1]
		if strings.HasPrefix(name, "\"") && strings.HasSuffix(name, "\"") {
			name = strings.Trim(name, "\"")
		}
		if strings.TrimSpace(name) == "" || strings.TrimSpace(version) == "" {
			return nil, nil, fmt.Errorf("line %d: invalid module", lineNumber)
		}
		indirect := len(parts) > 1 && strings.Contains(" "+parts[1]+" ", " indirect ")
		relation, evidence := "direct", "go.mod require without // indirect"
		if indirect {
			relation, evidence = "transitive", "go.mod require // indirect (declared indirect, not verified import graph)"
		}
		key := name + "\x00" + version
		if seen[key] {
			return nil, nil, fmt.Errorf("line %d: duplicate module requirement %s", lineNumber, name)
		}
		seen[key] = true
		deps = append(deps, Dependency{Ecosystem: "go", Name: name, Version: version, Relationship: relation, Manifest: manifest, Source: "go.mod", Evidence: evidence})
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, fmt.Errorf("scan go.mod: %w", err)
	}
	if inRequire || inOtherBlock {
		return nil, nil, fmt.Errorf("unterminated go.mod block")
	}
	if sawReplace {
		warnings = append(warnings, "replace directives present: inventory shows required versions, not necessarily effective replacements")
	}
	warnings = append(warnings, "classification uses go.mod // indirect metadata; go.sum is not an exact transitive dependency graph")
	return deps, warnings, nil
}
