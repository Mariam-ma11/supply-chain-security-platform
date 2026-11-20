package scanners

import (
	"encoding/json"
	"fmt"
	"sort"
)

type moduleEdge struct {
	FromPURL string
	ToPURL   string
}

func addSBOMDependencies(raw []byte, edges []moduleEdge) ([]byte, error) {
	var bom struct {
		BomFormat  string `json:"bomFormat"`
		Components []struct {
			Ref  string `json:"bom-ref"`
			PURL string `json:"purl"`
		} `json:"components"`
	}

	if err := json.Unmarshal(raw, &bom); err != nil {
		return nil, fmt.Errorf("invalid SBOM JSON: %w", err)
	}
	if bom.BomFormat != "CycloneDX" {
		return nil, fmt.Errorf("not a CycloneDX SBOM")
	}

	// Syft can report multiple BOM entries for the same package identity.
	// Preserve all components, but use one deterministic bom-ref when
	// attaching module-level dependency edges to that PURL.
	refs := make(map[string]string)
	for _, c := range bom.Components {
		if c.Ref == "" || c.PURL == "" {
			continue
		}
		if current, exists := refs[c.PURL]; !exists || c.Ref < current {
			refs[c.PURL] = c.Ref
		}
	}

	validRefs := make(map[string]bool)
	for _, c := range bom.Components {
		if c.Ref != "" {
			validRefs[c.Ref] = true
		}
	}

	var root struct {
		Metadata struct {
			Component struct {
				Ref string `json:"bom-ref"`
			} `json:"component"`
		} `json:"metadata"`
	}

	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, err
	}

	if root.Metadata.Component.Ref != "" {
		validRefs[root.Metadata.Component.Ref] = true
	}

	var document map[string]json.RawMessage
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, err
	}

	graph := make(map[string]map[string]bool)

	// Preserve any existing dependency relationships.
	var existing []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	}
	if value, ok := document["dependencies"]; ok {
		if err := json.Unmarshal(value, &existing); err != nil {
			return nil, fmt.Errorf("invalid dependency graph: %w", err)
		}
	}
	for _, d := range existing {
		if !validRefs[d.Ref] {
			return nil, fmt.Errorf("unknown dependency source reference: %s", d.Ref)
		}
		if graph[d.Ref] == nil {
			graph[d.Ref] = make(map[string]bool)
		}
		for _, target := range d.DependsOn {
			if !validRefs[target] {
				return nil, fmt.Errorf("unknown dependency target reference: %s", target)
			}
			graph[d.Ref][target] = true
		}
	}

	for _, edge := range edges {
		from, fromOK := refs[edge.FromPURL]
		to, toOK := refs[edge.ToPURL]
		if !fromOK || !toOK || from == to {
			continue
		}
		if graph[from] == nil {
			graph[from] = make(map[string]bool)
		}
		graph[from][to] = true
	}

	type dependency struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	}

	var result []dependency
	for ref, targets := range graph {
		d := dependency{
			Ref:       ref,
			DependsOn: []string{},
		}
		for target := range targets {
			d.DependsOn = append(d.DependsOn, target)
		}
		sort.Strings(d.DependsOn)
		result = append(result, d)
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].Ref < result[j].Ref
	})

	if result == nil {
		result = []dependency{}
	}

	encoded, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	document["dependencies"] = encoded

	return json.Marshal(document)
}
