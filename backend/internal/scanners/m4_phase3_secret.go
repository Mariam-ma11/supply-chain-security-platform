package scanners

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"scanova/backend/pkg/scannercontract"
)

var m4Rule = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,119}$`)

// Only metadata crosses the scanner boundary. The known sensitive fields are
// read transiently to prevent their accidental appearance in exported metadata.
func parseGitleaksWorkspace(raw []byte, workspace string) ([]scannercontract.Finding, error) {
	if len(raw) > maxReportBytes {
		return nil, errors.New("invalid Gitleaks report")
	}
	raw = []byte(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || raw[0] != '[' || len(raw) > maxReportBytes {
		return nil, errors.New("invalid Gitleaks report")
	}
	var records []*struct {
		RuleID, File, Secret, Match, Line string
		StartLine                         int
	}
	if err := json.Unmarshal(raw, &records); err != nil || len(records) > 10000 {
		return nil, errors.New("invalid Gitleaks report")
	}
	out := make([]scannercontract.Finding, 0, len(records))
	seen := make(map[string]bool)
	for _, r := range records {
		if r == nil {
			return nil, errors.New("invalid Gitleaks finding")
		}
		rule := r.RuleID
		path := r.File
		containsSecret := func(s string) bool {
			for _, v := range []string{r.Secret, r.Match, r.Line} {
				if v != "" && v != "REDACTED" && v != "[REDACTED]" && strings.Contains(s, v) {
					return true
				}
			}
			return false
		}
		if !m4Rule.MatchString(rule) || containsSecret(rule) {
			rule = "possible-secret"
		}
		if filepath.IsAbs(path) && workspace != "" {
			if rel, err := filepath.Rel(workspace, path); err == nil {
				path = rel
			}
		}
		path = filepath.ToSlash(path)
		if !filepath.IsLocal(path) || strings.Contains(path, "\\") || strings.Contains(path, ":") || strings.IndexFunc(path, unicode.IsControl) >= 0 || !utf8.ValidString(path) || len(path) > 500 || containsSecret(path) || containsSecret(r.File) {
			path = "[REDACTED]"
		} else {
			path = filepath.ToSlash(filepath.Clean(path))
		}
		if path == "." {
			path = "[REDACTED]"
		}
		line := r.StartLine
		if line < 0 {
			return nil, errors.New("invalid Gitleaks finding location")
		}
		// Deliberately ignore the external fingerprint and any secret-derived hash.
		id := fmt.Sprintf("m4-v1:%s:%s:%d", rule, path, line)
		finding := find(scannercontract.High, "secret", id, "Potential secret: "+rule)
		finding.FilePath = path
		finding.LineNumber = line
		finding.EvidenceRedacted = "[REDACTED]"
		if !seen[finding.ID] {
			seen[finding.ID] = true
			out = append(out, finding)
		}
	}
	return out, nil
}
