package scanners

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const maxGoManifestBytes = 1 << 20

// addGoModDependencyGraph reads a staged manifest only. It never invokes the Go toolchain.
// This builds root -> explicitly direct module edges, not a full transitive graph.
func addGoModDependencyGraph(raw []byte, workspace string) ([]byte, error) {
	filename := filepath.Join(workspace, "go.mod")
	info, err := os.Lstat(filename)
	if errors.Is(err, os.ErrNotExist) {
		return raw, nil
	}
	if err != nil {
		return nil, fmt.Errorf("go.mod inspection failed: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxGoManifestBytes {
		return nil, errors.New("unsafe or oversized go.mod")
	}
	content, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("go.mod read failed: %w", err)
	}
	if len(content) > maxGoManifestBytes {
		return nil, errors.New("go.mod too large")
	}
	moduleName, requirements, hasReplacement, err := directGoRequirements(content)
	if err != nil {
		return nil, err
	}
	if hasReplacement || len(requirements) == 0 {
		return raw, nil
	}

	var bom struct {
		BomFormat  string `json:"bomFormat"`
		Components []struct {
			Ref  string `json:"bom-ref"`
			PURL string `json:"purl"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &bom); err != nil {
		return nil, fmt.Errorf("invalid CycloneDX JSON: %w", err)
	}
	if bom.BomFormat != "CycloneDX" {
		return nil, errors.New("not CycloneDX")
	}
	present := make(map[string]bool)
	usedRefs := make(map[string]bool)
	for _, c := range bom.Components {
		if c.Ref != "" {
			usedRefs[c.Ref] = true
		}
		if c.PURL != "" && c.Ref != "" {
			present[c.PURL] = true
		}
	}
	rootPURL := "pkg:golang/" + moduleName
	edges := make([]moduleEdge, 0, len(requirements))
	for _, requirement := range requirements {
		purl := "pkg:golang/" + requirement
		if present[purl] {
			edges = append(edges, moduleEdge{FromPURL: rootPURL, ToPURL: purl})
		}
	}
	if len(edges) == 0 {
		return raw, nil
	}

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if !present[rootPURL] {
		hash := sha256.Sum256([]byte(moduleName))
		rootRef := "depscope:go-root:" + hex.EncodeToString(hash[:12])
		if usedRefs[rootRef] {
			return nil, errors.New("root ref collision")
		}
		component, err := json.Marshal(struct {
			Ref  string `json:"bom-ref"`
			Type string `json:"type"`
			Name string `json:"name"`
			PURL string `json:"purl"`
		}{Ref: rootRef, Type: "application", Name: moduleName, PURL: rootPURL})
		if err != nil {
			return nil, err
		}
		var components []json.RawMessage
		if err := json.Unmarshal(doc["components"], &components); err != nil {
			return nil, err
		}
		components = append(components, component)
		doc["components"], err = json.Marshal(components)
		if err != nil {
			return nil, err
		}
	}
	enriched, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	out, err := addSBOMDependencies(enriched, edges)
	if err != nil {
		return nil, err
	}
	if len(out) > maxReportBytes {
		return nil, errors.New("enriched SBOM too large")
	}
	return out, nil
}

type goRequirement struct{ Path, Version string }

func directGoRequirements(data []byte) (module string, direct []string, hasReplacement bool, err error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), maxGoManifestBytes)
	inRequire := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "replace ") || line == "replace(" || line == "replace (" {
			hasReplacement = true
		}
		if inRequire {
			if line == ")" {
				inRequire = false
				continue
			}
			if e := appendGoRequirement(line, &direct); e != nil {
				return "", nil, false, e
			}
			continue
		}
		if strings.HasPrefix(line, "module ") {
			parts := strings.Fields(line)
			if len(parts) < 2 {
				return "", nil, false, errors.New("invalid module directive")
			}
			module = parts[1]
			if strings.HasPrefix(module, `"`) {
				module, err = strconv.Unquote(module)
				if err != nil {
					return "", nil, false, err
				}
			}
		}
		if line == "require (" || line == "require(" {
			inRequire = true
			continue
		}
		if strings.HasPrefix(line, "require ") {
			if e := appendGoRequirement(strings.TrimSpace(strings.TrimPrefix(line, "require ")), &direct); e != nil {
				return "", nil, false, e
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return "", nil, false, err
	}
	if inRequire || module == "" {
		return "", nil, false, errors.New("incomplete go.mod")
	}
	if strings.ContainsAny(module, " \t\r\n") {
		return "", nil, false, errors.New("invalid module path")
	}
	return module, direct, hasReplacement, nil
}

func appendGoRequirement(line string, direct *[]string) error {
	if strings.Contains(line, "// indirect") {
		return nil
	}
	fields := strings.Fields(strings.SplitN(line, "//", 2)[0])
	if len(fields) != 2 {
		return fmt.Errorf("invalid require entry: %q", line)
	}
	path := fields[0]
	if strings.HasPrefix(path, `"`) {
		var err error
		path, err = strconv.Unquote(path)
		if err != nil {
			return err
		}
	}
	if strings.ContainsAny(path, " \t\r\n@") {
		return errors.New("invalid required module path")
	}
	*direct = append(*direct, path+"@"+fields[1])
	return nil
}
