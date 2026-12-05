package scannercontract

import (
	"encoding/json"
	"errors"
	"strings"
)

// Never place raw passwords, API keys, tokens or environment dumps in these fields.
// SecretScanner evidence should be redacted before a Result is created.
type Finding struct {
	ID               string   `json:"id"`
	Title            string   `json:"title"`
	Severity         Severity `json:"severity"`
	Category         string   `json:"category"`
	PackageName      string   `json:"package_name,omitempty"`
	InstalledVersion string   `json:"installed_version,omitempty"`
	FixedVersion     string   `json:"fixed_version,omitempty"`
	VulnerabilityID  string   `json:"vulnerability_id,omitempty"`
	FilePath         string   `json:"file_path,omitempty"`
	LineNumber       int      `json:"line_number,omitempty"`
	EvidenceRedacted string   `json:"evidence_redacted,omitempty"`
}
type Component struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem,omitempty"`
	PURL      string `json:"purl,omitempty"`
}
type SBOMArtifact struct {
	Format       string `json:"format"`
	Version      string `json:"version"`
	RelativePath string `json:"relative_path"`
}
type ScanError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}
type Result struct {
	ContractVersion string        `json:"contract_version"`
	ScanID          string        `json:"scan_id"`
	ScannerType     ScannerType   `json:"scanner_type"`
	Status          Status        `json:"status"`
	Findings        []Finding     `json:"findings"`
	Components      []Component   `json:"components,omitempty"`
	SBOM            *SBOMArtifact `json:"sbom,omitempty"`
	Errors          []ScanError   `json:"errors"`
	// M2.4: structured, public advisory/manifest metadata only; no secrets.
	DependencyAnalysis json.RawMessage `json:"dependency_analysis,omitempty"`
}

func (r Result) Validate() error {
	if r.ContractVersion != ContractVersion {
		return errors.New("unsupported contract version")
	}
	if strings.TrimSpace(r.ScanID) == "" || !r.ScannerType.Valid() || !r.Status.Valid() {
		return errors.New("missing or invalid result identifiers/status")
	}
	if r.Status == Failed && len(r.Errors) == 0 {
		return errors.New("failed results require an error")
	}
	for _, f := range r.Findings {
		if strings.TrimSpace(f.ID) == "" || strings.TrimSpace(f.Title) == "" || !f.Severity.Valid() || strings.TrimSpace(f.Category) == "" {
			return errors.New("invalid finding")
		}
		if f.LineNumber < 0 {
			return errors.New("invalid finding line number")
		}
	}
	if r.ScannerType == Secret {
		if err := validateSecretResult(r); err != nil {
			return err
		}
	}
	for _, c := range r.Components {
		if strings.TrimSpace(c.Name) == "" || strings.TrimSpace(c.Version) == "" {
			return errors.New("invalid component")
		}
	}
	if len(r.DependencyAnalysis) > 0 {
		if r.ScannerType != Dependency || len(r.DependencyAnalysis) > 4<<20 || !json.Valid(r.DependencyAnalysis) {
			return errors.New("invalid dependency analysis payload")
		}
	}
	if r.SBOM != nil && (r.ScannerType != SBOM || r.SBOM.Format != "cyclonedx-json" || strings.TrimSpace(r.SBOM.RelativePath) == "") {
		return errors.New("invalid SBOM artifact")
	}
	return nil
}
