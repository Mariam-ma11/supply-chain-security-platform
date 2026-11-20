package scanners

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"scanova/backend/pkg/scannercontract"
)

// parseTrivy retains existing vulnerability handling, and additionally normalizes
// Trivy's separate Misconfigurations array into DEPSCOPE Finding records.
func parseTrivy(raw []byte) ([]scannercontract.Finding, error) {
	findings, err := parseTrivyBaseM5(raw)
	if err != nil {
		return nil, err
	}
	configs, err := parseM5TrivyMisconfigurations(raw)
	if err != nil {
		return nil, err
	}
	// The existing DEPSCOPE parser already emits container-misconfig
	// findings for the same Trivy Misconfigurations records. Replace those
	// legacy projections with the validated, sanitized representation, rather
	// than appending a second copy of every issue.
	// If the report contains no misconfigurations, preserve legacy output.
	if len(configs) == 0 {
		return findings, nil
	}
	deduplicated := make([]scannercontract.Finding, 0, len(findings)+len(configs))
	for _, f := range findings {
		if strings.Contains(strings.ToLower(f.Category), "misconfig") {
			continue
		}
		deduplicated = append(deduplicated, f)
	}
	return append(deduplicated, configs...), nil
}

func parseM5TrivyMisconfigurations(raw []byte) ([]scannercontract.Finding, error) {
	var report struct {
		Results []struct {
			Target            string `json:"Target"`
			Misconfigurations []struct {
				ID            string `json:"ID"`
				AVDID         string `json:"AVDID"`
				Title         string `json:"Title"`
				Severity      string `json:"Severity"`
				CauseMetadata struct {
					StartLine int `json:"StartLine"`
				} `json:"CauseMetadata"`
			} `json:"Misconfigurations"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, fmt.Errorf("invalid Trivy configuration report: %w", err)
	}
	out := make([]scannercontract.Finding, 0)
	seen := map[string]bool{}
	for _, section := range report.Results {
		for index, issue := range section.Misconfigurations {
			rule := strings.TrimSpace(issue.ID)
			if rule == "" {
				rule = strings.TrimSpace(issue.AVDID)
			}
			if rule == "" {
				return nil, fmt.Errorf("Trivy misconfiguration missing rule ID")
			}
			severity := scannercontract.Severity(strings.ToUpper(strings.TrimSpace(issue.Severity)))
			if !severity.Valid() {
				return nil, fmt.Errorf("unsupported Trivy misconfiguration severity for rule %s", rule)
			}
			title := strings.TrimSpace(issue.Title)
			if title == "" {
				title = rule
			}
			// Use only public rule metadata. Do not persist config snippets/Description.
			target := strings.TrimSpace(section.Target)
			if target == "" {
				target = "container-image"
			}
			line := issue.CauseMetadata.StartLine
			if line < 0 {
				line = 0
			}
			key := rule + "|" + target + "|" + strconv.Itoa(line) + "|" + strconv.Itoa(index)
			sum := sha256.Sum256([]byte(key))
			id := "trivy-config-" + hex.EncodeToString(sum[:12])
			if seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, scannercontract.Finding{
				ID: id, Title: title, Category: "container-misconfig", Severity: severity,
				FilePath: target, LineNumber: line,
			})
		}
	}
	return out, nil
}
