package scanners

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"scanova/backend/pkg/scannercontract"
)

// OSV JSON is produced by `osv-scanner scan source ... --format=json`.
func parseOSV(raw []byte) ([]scannercontract.Finding, error) {
	var obj struct {
		Results []struct {
			Packages []struct {
				Package         struct{ Name, Version, Ecosystem string } `json:"package"`
				Vulnerabilities []struct {
					ID               string
					Summary          string
					DatabaseSpecific struct{ Severity string } `json:"database_specific"`
				} `json:"vulnerabilities"`
			} `json:"packages"`
		} `json:"results"`
	}
	if !json.Valid(raw) || !strings.Contains(string(raw), `"results"`) || json.Unmarshal(raw, &obj) != nil {
		return nil, fmt.Errorf("invalid OSV JSON")
	}
	out := []scannercontract.Finding{}
	for _, r := range obj.Results {
		for _, p := range r.Packages {
			for _, v := range p.Vulnerabilities {
				if v.ID == "" || p.Package.Name == "" {
					continue
				}
				item := find(normalizeSeverity(v.DatabaseSpecific.Severity), "dependency", v.ID+"|"+p.Package.Name+"|"+p.Package.Version, "Vulnerable dependency: "+p.Package.Name+" ("+v.ID+")")
				item.VulnerabilityID = safeText(v.ID, 200)
				item.PackageName = safeText(p.Package.Name, 500)
				item.InstalledVersion = safeText(p.Package.Version, 100)
				out = append(out, item)
			}
		}
	}
	return out, nil
}

func parseAndSaveSBOM(raw []byte, artifactRoot, scanID string) ([]scannercontract.Component, *scannercontract.SBOMArtifact, error) {
	if len(raw) > maxReportBytes || !validUUID(scanID) {
		return nil, nil, fmt.Errorf("invalid artifact data")
	}
	var bom struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Name, Version, PURL, Type string
			Properties                []struct{ Name, Value string } `json:"properties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &bom); err != nil {
		return nil, nil, fmt.Errorf("invalid CycloneDX JSON")
	}
	if bom.BomFormat != "CycloneDX" || bom.SpecVersion == "" {
		return nil, nil, fmt.Errorf("unexpected SBOM format")
	}
	items := []scannercontract.Component{}
	for _, c := range bom.Components {
		if c.Name == "" {
			continue
		}
		version := c.Version
		if version == "" {
			version = "unknown"
		}
		items = append(items, scannercontract.Component{Name: safeText(c.Name, 500), Version: safeText(version, 200), PURL: safeText(c.PURL, 1000)})
	}
	// Each report is immutable per scan and created with private permissions.
	// Never place generated files under the source workspace.
	destDir := filepath.Join(artifactRoot, scanID)
	if err := os.MkdirAll(destDir, 0700); err != nil {
		return nil, nil, fmt.Errorf("artifact storage unavailable")
	}
	dest := filepath.Join(destDir, "bom.cdx.json")
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, nil, fmt.Errorf("SBOM report already exists or cannot be stored")
	}
	_, err = f.Write(raw)
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		_ = os.Remove(dest)
		return nil, nil, fmt.Errorf("failed writing SBOM report")
	}
	return items, &scannercontract.SBOMArtifact{Format: "cyclonedx-json", Version: safeText(bom.SpecVersion, 20), RelativePath: filepath.Join(scanID, "bom.cdx.json")}, nil
}

func parseGitleaks(raw []byte) ([]scannercontract.Finding, error) {
	if strings.TrimSpace(string(raw)) == "" {
		return []scannercontract.Finding{}, nil
	}
	// Explicitly exclude Match, Secret, Line, Commit message, Author and all
	// other fields that can contain raw secrets from the output schema.
	var input []struct {
		RuleID      string
		Description string
		File        string
		StartLine   int
		Fingerprint string
	}
	if err := json.Unmarshal(raw, &input); err != nil {
		return nil, fmt.Errorf("invalid Gitleaks JSON")
	}
	out := []scannercontract.Finding{}
	for _, s := range input {
		rule := safeText(s.RuleID, 120)
		if rule == "" {
			rule = "possible-secret"
		}
		id := s.Fingerprint
		if id == "" {
			id = rule + "|" + s.File + fmt.Sprint(s.StartLine)
		}
		finding := find(scannercontract.High, "secret", id, "Potential secret: "+rule)
		finding.FilePath = safeText(s.File, 500)
		if s.StartLine > 0 {
			finding.LineNumber = s.StartLine
		}
		finding.EvidenceRedacted = "[REDACTED]"
		out = append(out, finding)
	}
	return out, nil
}

func parseTrivyBaseM5(raw []byte) ([]scannercontract.Finding, error) {
	var data struct {
		Results []struct {
			Target          string
			Vulnerabilities []struct {
				VulnerabilityID, PkgName, InstalledVersion, FixedVersion, Severity string
			}
			Misconfigurations []struct{ ID, Title, Severity string }
		}
	}
	if !json.Valid(raw) || !strings.Contains(string(raw), `"Results"`) || json.Unmarshal(raw, &data) != nil {
		return nil, fmt.Errorf("invalid Trivy JSON")
	}
	out := []scannercontract.Finding{}
	for _, r := range data.Results {
		for _, v := range r.Vulnerabilities {
			if v.VulnerabilityID == "" {
				continue
			}
			f := find(normalizeSeverity(v.Severity), "container", v.VulnerabilityID+"|"+v.PkgName+"|"+v.InstalledVersion+"|"+r.Target, "Container package vulnerability: "+v.VulnerabilityID)
			f.PackageName = safeText(v.PkgName, 500)
			f.InstalledVersion = safeText(v.InstalledVersion, 100)
			f.FixedVersion = safeText(v.FixedVersion, 100)
			f.VulnerabilityID = safeText(v.VulnerabilityID, 200)
			out = append(out, f)
		}
		for _, m := range r.Misconfigurations {
			if m.ID == "" {
				continue
			}
			f := find(normalizeSeverity(m.Severity), "container-misconfig", m.ID+"|"+r.Target, "Container configuration: "+m.ID)
			f.VulnerabilityID = safeText(m.ID, 200)
			out = append(out, f)
		}
	}
	return out, nil
}

func sha256File(path string) (string, error) {
	b, err := readSmall(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
