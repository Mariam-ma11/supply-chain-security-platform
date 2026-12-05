// Package m2reconcile checks dependency finding identities and correlates findings
// with the same scan's SBOM without guessing missing ecosystem information.
package m2reconcile

import (
	"errors"
	"sort"
	"strings"
)

type Finding struct{ ID, Advisory, Name, Version, Severity, PURL string }
type Component struct{ ID, Name, Version, PURL string }
type Link struct{ FindingID, Advisory, Name, Version, Severity, ComponentID, PURL, Status string }

func ValidateFindings(fs []Finding) error {
	seen := map[string]bool{}
	for _, f := range fs {
		if strings.TrimSpace(f.ID) == "" || strings.TrimSpace(f.Advisory) == "" || strings.TrimSpace(f.Name) == "" || strings.TrimSpace(f.Version) == "" {
			return errors.New("dependency finding missing identity")
		}
		if seen[f.ID] {
			return errors.New("duplicate dependency finding identity")
		}
		seen[f.ID] = true
		switch strings.ToLower(f.Severity) {
		case "critical", "high", "medium", "low", "info", "unknown":
		default:
			return errors.New("unsupported dependency severity")
		}
	}
	return nil
}

// Match uses an exact PURL when available, otherwise exact name/version, with
// a narrowly scoped Go v-prefix equivalence only for pkg:golang components.
// Name/version-only matches are candidates, not proof of ecosystem identity.
func Match(fs []Finding, cs []Component) ([]Link, error) {
	if err := ValidateFindings(fs); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, c := range cs {
		if c.ID == "" || seen[c.ID] {
			return nil, errors.New("missing or duplicate component ID")
		}
		seen[c.ID] = true
	}
	out := make([]Link, 0, len(fs))
	for _, f := range fs {
		l := Link{FindingID: f.ID, Advisory: f.Advisory, Name: f.Name, Version: f.Version, Severity: f.Severity, Status: "unmatched"}
		candidates := []Component{}
		for _, c := range cs {
			if f.PURL != "" {
				if f.PURL == c.PURL {
					candidates = append(candidates, c)
				}
				continue
			}
			if f.Name != c.Name {
				continue
			}
			same := f.Version == c.Version
			if strings.HasPrefix(c.PURL, "pkg:golang/") {
				same = same || strings.TrimPrefix(f.Version, "v") == strings.TrimPrefix(c.Version, "v")
			}
			if same {
				candidates = append(candidates, c)
			}
		}
		if len(candidates) == 1 {
			l.ComponentID = candidates[0].ID
			l.PURL = candidates[0].PURL
			l.Status = "name-version-candidate"
			if f.PURL != "" {
				l.Status = "exact-purl"
			}
		} else if len(candidates) > 1 {
			l.Status = "ambiguous"
		}
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FindingID < out[j].FindingID })
	return out, nil
}
