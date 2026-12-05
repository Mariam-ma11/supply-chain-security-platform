package scannercontract

import (
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var secretTitle = regexp.MustCompile(`^Potential secret: [a-zA-Z0-9][a-zA-Z0-9_.-]{0,119}$`)

// Validate the safe shape at both the orchestration and persistence boundaries.
// The trusted adapter must already have removed known secret values.
func validateSecretResult(r Result) error {
	if len(r.Components) != 0 || r.SBOM != nil || len(r.DependencyAnalysis) != 0 {
		return errors.New("unexpected secret result payload")
	}
	for _, f := range r.Findings {
		if f.Category != "secret" || f.EvidenceRedacted != "[REDACTED]" || !secretTitle.MatchString(f.Title) || f.PackageName != "" || f.InstalledVersion != "" || f.FixedVersion != "" || f.VulnerabilityID != "" {
			return errors.New("unsafe secret finding metadata")
		}
		if f.FilePath != "" && (!filepath.IsLocal(f.FilePath) || strings.ContainsAny(f.FilePath, "\\:") || strings.IndexFunc(f.FilePath, unicode.IsControl) >= 0 || !utf8.ValidString(f.FilePath) || len(f.FilePath) > 500) {
			return errors.New("unsafe secret finding path")
		}
	}
	return nil
}
