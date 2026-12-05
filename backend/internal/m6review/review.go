// Package m6review keeps heuristic package review distinct from scanner severity.
package m6review

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

type Component struct {
	Name    string `gorm:"column:name"`
	Version string `gorm:"column:version"`
	PURL    string `gorm:"column:purl"`
}
type Package struct{ Ecosystem, Name, Version string }

// Inventory accepts only identifiable versioned package components, not manifests,
// files, or unversioned roots. Registry provenance is never inferred from a PURL.
func Inventory(cs []Component) ([]Package, int) {
	out := []Package{}
	seen := map[Package]bool{}
	excluded := 0
	for _, c := range cs {
		p := strings.TrimSpace(c.PURL)
		n := strings.TrimSpace(c.Name)
		v := strings.TrimSpace(c.Version)
		if !strings.HasPrefix(p, "pkg:") || n == "" || v == "" || strings.EqualFold(v, "unknown") || strings.ContainsAny(n+v, " \t\r\n") {
			excluded++
			continue
		}
		t, rest, ok := strings.Cut(strings.TrimPrefix(p, "pkg:"), "/")
		if !ok {
			excluded++
			continue
		}
		// A versioned PURL is required; do not infer missing identity.
		rest = strings.SplitN(strings.SplitN(rest, "?", 2)[0], "#", 2)[0]
		at := strings.LastIndex(rest, "@")
		if at <= 0 || at == len(rest)-1 {
			excluded++
			continue
		}
		pv, e := url.PathUnescape(rest[at+1:])
		if e != nil || pv != v {
			excluded++
			continue
		}
		pn, e := url.PathUnescape(rest[:at])
		if e != nil || pn != n {
			excluded++
			continue
		}
		switch t {
		case "golang":
			t = "go"
		case "npm", "pypi", "maven", "nuget", "cargo", "gem", "composer":
		default:
			excluded++
			continue
		}
		x := Package{t, n, v}
		if seen[x] {
			continue
		}
		seen[x] = true
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Version < b.Version
	})
	return out, excluded
}

type PackageRisk struct {
	ID    string
	Score *int
	Rank  int
}
type Coverage struct {
	Total      int  `json:"total"`
	Scored     int  `json:"scored"`
	Unassessed int  `json:"unassessed"`
	MaxScore   *int `json:"max_score"`
}

func Summarize(rows []PackageRisk) (Coverage, error) {
	c := Coverage{Total: len(rows)}
	ids := map[string]bool{}
	ranks := map[int]bool{}
	for _, r := range rows {
		if r.ID == "" || ids[r.ID] || r.Rank < 1 || r.Rank > len(rows) || ranks[r.Rank] {
			return c, fmt.Errorf("invalid package assessment identity or rank")
		}
		ids[r.ID] = true
		ranks[r.Rank] = true
		if r.Score == nil {
			c.Unassessed++
			continue
		}
		v := *r.Score
		if v < 0 || v > 100 {
			return c, fmt.Errorf("invalid package review score")
		}
		c.Scored++
		if c.MaxScore == nil || v > *c.MaxScore {
			x := v
			c.MaxScore = &x
		}
	}
	return c, nil
}
