// Package maliciouspackage provides conservative, offline supply-chain
// detection signals. Findings are review candidates, never proof of malware.
// Registry reputation and code-behavior analysis belong to later phases.
package maliciouspackage

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"
)

const (
	RuleTyposquatting       = "TYPOSQUATTING_CANDIDATE"
	RuleDependencyConfusion = "DEPENDENCY_CONFUSION_CANDIDATE"
	NeedsReview             = "needs_review"
)

// Package is one dependency supplied by a trusted inventory/scanner result.
// RegistryURL is the source registry (not an arbitrary package website).
type Package struct {
	Ecosystem   string
	Name        string
	Version     string
	RegistryURL string
}

// Policy must be populated from trusted project configuration, not from the
// untrusted dependency itself. Lists are keyed by ecosystem (npm, pypi, ...).
type Policy struct {
	TrustedPackages    map[string][]string
	InternalPackages   map[string][]string
	ApprovedRegistries map[string][]string
}

// Finding identifies a suspicious indicator; no package is declared malicious.
// Risk scoring is intentionally deferred to M6 Task 3.
type Finding struct {
	ID           string
	RuleID       string
	Ecosystem    string
	PackageName  string
	Version      string
	MatchedName  string
	RegistryURL  string
	Explanation  string
	ReviewStatus string
}

type registry struct {
	scheme, host, root string
}

func ecosystemName(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func canonicalName(ecosystem, name string) string {
	name = strings.TrimSpace(name)
	switch ecosystem {
	case "pypi", "python":
		// PEP 503 normalized project names: [-_.]+ are equivalent.
		name = strings.ToLower(name)
		var b strings.Builder
		lastDash := false
		for _, r := range name {
			if r == '-' || r == '_' || r == '.' {
				if !lastDash {
					b.WriteByte('-')
				}
				lastDash = true
			} else {
				b.WriteRune(r)
				lastDash = false
			}
		}
		return b.String()
	case "npm", "nuget":
		return strings.ToLower(name)
	default:
		// Go module paths, Maven coordinates, etc. may be case-sensitive.
		return name
	}
}

func parseRegistry(s string) (registry, error) {
	s = strings.TrimSpace(s)
	u, err := url.Parse(s)
	if err != nil || u == nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return registry{}, fmt.Errorf("invalid registry URL")
	}
	// Keep scheme, host and a *path-segment-bounded* prefix, not substring
	// matching; internal.example.evil must never match internal.example.
	root := path.Clean("/" + strings.TrimPrefix(u.Path, "/"))
	return registry{scheme: strings.ToLower(u.Scheme), host: strings.ToLower(u.Host), root: root}, nil
}

func isApproved(actual registry, approved []registry) bool {
	for _, p := range approved {
		if actual.scheme != p.scheme || actual.host != p.host {
			continue
		}
		if p.root == "/" || actual.root == p.root || strings.HasPrefix(actual.root, p.root+"/") {
			return true
		}
	}
	return false
}

// oneEditOrTranspose detects a single insertion, deletion, substitution, or
// neighboring transposition. Intentionally conservative for fewer false alarms.
func oneEditOrTranspose(a, b string) bool {
	if a == b {
		return false
	}
	x, y := []rune(a), []rune(b)
	if len(x)-len(y) > 1 || len(y)-len(x) > 1 {
		return false
	}
	if len(x) == len(y) {
		mismatch := make([]int, 0, 3)
		for i := range x {
			if x[i] != y[i] {
				mismatch = append(mismatch, i)
				if len(mismatch) > 2 {
					return false
				}
			}
		}
		if len(mismatch) == 1 {
			return true
		}
		return len(mismatch) == 2 && mismatch[1] == mismatch[0]+1 &&
			x[mismatch[0]] == y[mismatch[1]] && x[mismatch[1]] == y[mismatch[0]]
	}
	// For a length difference of one, skip one rune in the longer string.
	if len(x) < len(y) {
		x, y = y, x
	}
	i, j, skipped := 0, 0, false
	for i < len(x) && j < len(y) {
		if x[i] == y[j] {
			i++
			j++
			continue
		}
		if skipped {
			return false
		}
		skipped = true
		i++
	}
	return true
}

func newFinding(rule string, p Package, ec, matched, note string) Finding {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		rule, ec, canonicalName(ec, p.Name), p.Version, matched, p.RegistryURL,
	}, "|")))
	return Finding{
		ID: hex.EncodeToString(sum[:]), RuleID: rule,
		Ecosystem: ec, PackageName: p.Name, Version: p.Version,
		MatchedName: matched, RegistryURL: p.RegistryURL,
		Explanation: note, ReviewStatus: NeedsReview,
	}
}

// Detect uses only project-supplied trusted package names and internal registry
// allowlists. It does not connect to registries, install, or execute packages.
// Zero findings does NOT imply that dependencies are safe.
func Detect(packages []Package, policy Policy) ([]Finding, error) {
	if len(packages) > 10000 {
		return nil, fmt.Errorf("too many packages")
	}

	trusted := make(map[string]map[string]struct{})
	internal := make(map[string]map[string]struct{})
	allow := make(map[string][]registry)
	for ec, names := range policy.TrustedPackages {
		e := ecosystemName(ec)
		if len(names) > 1000 {
			return nil, fmt.Errorf("too many trusted packages for %s", e)
		}
		if trusted[e] == nil {
			trusted[e] = make(map[string]struct{})
		}
		for _, n := range names {
			if strings.TrimSpace(n) == "" || len(n) > 255 {
				return nil, fmt.Errorf("invalid trusted package")
			}
			trusted[e][canonicalName(e, n)] = struct{}{}
		}
	}
	for ec, names := range policy.InternalPackages {
		e := ecosystemName(ec)
		if internal[e] == nil {
			internal[e] = make(map[string]struct{})
		}
		for _, n := range names {
			if strings.TrimSpace(n) == "" || len(n) > 255 {
				return nil, fmt.Errorf("invalid internal package")
			}
			internal[e][canonicalName(e, n)] = struct{}{}
		}
	}
	for ec, urls := range policy.ApprovedRegistries {
		e := ecosystemName(ec)
		for _, raw := range urls {
			r, err := parseRegistry(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid allowlisted registry for %s: %w", e, err)
			}
			allow[e] = append(allow[e], r)
		}
	}
	for ec, names := range internal {
		if len(names) > 0 && len(allow[ec]) == 0 {
			return nil, fmt.Errorf("internal packages for %s require approved registry allowlist", ec)
		}
	}

	found := make([]Finding, 0)
	seen := make(map[string]bool)
	appendFinding := func(f Finding) {
		if !seen[f.ID] {
			seen[f.ID] = true
			found = append(found, f)
		}
	}
	for _, p := range packages {
		ec := ecosystemName(p.Ecosystem)
		name := canonicalName(ec, p.Name)
		if ec == "" || name == "" || len(p.Name) > 255 || len(p.Version) > 128 || len(p.RegistryURL) > 2048 ||
			strings.ContainsAny(p.Name, " \t\r\n") {
			return nil, fmt.Errorf("invalid package inventory entry")
		}
		// Registry unknown is not proof of dependency confusion. Refuse a
		// malformed URL rather than silently treating it as trusted.
		var actual registry
		if p.RegistryURL != "" {
			var err error
			actual, err = parseRegistry(p.RegistryURL)
			if err != nil {
				return nil, fmt.Errorf("invalid registry URL for %s/%s: %w", ec, p.Name, err)
			}
		}
		if _, isInternal := internal[ec][name]; isInternal && p.RegistryURL != "" && !isApproved(actual, allow[ec]) {
			appendFinding(newFinding(RuleDependencyConfusion, p, ec, "",
				"Configured internal-only package was sourced outside the approved registry; review provenance"))
		}
		for target := range trusted[ec] {
			// Short target names create excessive false positives.
			if len([]rune(target)) < 5 || name == target {
				continue
			}
			if oneEditOrTranspose(name, target) {
				appendFinding(newFinding(RuleTyposquatting, p, ec, target,
					"Dependency name is one edit away from a trusted package; manual verification required"))
			}
		}
	}
	sort.Slice(found, func(i, j int) bool {
		a, b := found[i], found[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.PackageName != b.PackageName {
			return a.PackageName < b.PackageName
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.ID < b.ID
	})
	return found, nil
}
