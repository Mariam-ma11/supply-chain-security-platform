// Package sbomcheck validates and summarizes DEPSCOPE's supported CycloneDX subset.
package sbomcheck

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

const MaxBytes = 16 << 20

type Component struct {
	Ref     string `json:"bom-ref"`
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl"`
}
type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}
type Document struct {
	Format   string `json:"bomFormat"`
	Version  string `json:"specVersion"`
	Metadata struct {
		Component Component `json:"component"`
	} `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies"`
}
type Summary struct {
	Components     int
	UniquePURLs    int
	Edges          int
	Direct         int
	Transitive     int
	Root           string
	Reachable      []string
	DirectRefs     []string
	TransitiveRefs []string
}

// Inspect preserves distinct BOM refs even when PURLs repeat. It never infers
// dependency edges from package names or from the presence of a package alone.
// Components without refs are allowed if no edge references them (legacy fixtures).
func Inspect(raw []byte, rootPURL string) (Document, Summary, error) {
	var d Document
	var s Summary
	if len(raw) > MaxBytes {
		return d, s, errors.New("SBOM exceeds size limit")
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return d, s, errors.New("invalid SBOM JSON")
	}
	if d.Format != "CycloneDX" || strings.TrimSpace(d.Version) == "" {
		return d, s, errors.New("invalid CycloneDX header")
	}
	refs := map[string]bool{}
	purls := map[string]bool{}
	rootCandidates := []string{}
	add := func(c Component) error {
		if c.Ref != "" {
			if refs[c.Ref] {
				return errors.New("duplicate BOM reference")
			}
			refs[c.Ref] = true
		}
		if c.PURL != "" && c.Ref != "" && c.PURL == rootPURL {
			rootCandidates = append(rootCandidates, c.Ref)
		}
		return nil
	}
	if err := add(d.Metadata.Component); err != nil {
		return d, s, err
	}
	for _, c := range d.Components {
		if err := add(c); err != nil {
			return d, s, err
		}
		if c.PURL != "" {
			purls[c.PURL] = true
		}
	}
	s.Components = len(d.Components)
	s.UniquePURLs = len(purls)
	graph := map[string]map[string]bool{}
	for _, dep := range d.Dependencies {
		if !refs[dep.Ref] {
			return d, s, errors.New("unknown graph source")
		}
		if graph[dep.Ref] == nil {
			graph[dep.Ref] = map[string]bool{}
		}
		for _, target := range dep.DependsOn {
			if !refs[target] {
				return d, s, errors.New("unknown graph target")
			}
			if !graph[dep.Ref][target] {
				graph[dep.Ref][target] = true
				s.Edges++
			}
		}
	}
	if rootPURL == "" {
		s.Root = d.Metadata.Component.Ref
	} else if len(rootCandidates) == 1 {
		s.Root = rootCandidates[0]
	} // ambiguous/missing root stays unknown
	if s.Root == "" {
		return d, s, nil
	}
	direct := graph[s.Root]
	seen := map[string]bool{s.Root: true}
	queue := []string{s.Root}
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		for target := range graph[v] {
			if !seen[target] {
				seen[target] = true
				queue = append(queue, target)
			}
		}
	}
	for ref := range seen {
		if ref == s.Root {
			continue
		}
		s.Reachable = append(s.Reachable, ref)
		if direct[ref] {
			s.DirectRefs = append(s.DirectRefs, ref)
		} else {
			s.TransitiveRefs = append(s.TransitiveRefs, ref)
		}
	}
	sort.Strings(s.Reachable)
	sort.Strings(s.DirectRefs)
	sort.Strings(s.TransitiveRefs)
	s.Direct = len(s.DirectRefs)
	s.Transitive = len(s.TransitiveRefs)
	return d, s, nil
}
