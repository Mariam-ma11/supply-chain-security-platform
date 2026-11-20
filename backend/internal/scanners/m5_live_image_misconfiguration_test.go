//go:build m5live

package scanners

import (
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Trivy's own JSON output is inspected here; normalization of misconfig findings
// into DEPSCOPE's Finding contract is covered separately by M5 Task 4.
func TestM5RealImageConfigurationMisconfigurationDetection(t *testing.T) {
	const image = "alpine:3.17.1"
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "trivy", "image", "--quiet", "--format", "json",
		"--scanners", "misconfig", "--image-config-scanners", "misconfig", image)
	output, err := command.CombinedOutput()
	if err != nil {
		if len(output) > 1800 {
			output = output[:1800]
		}
		t.Fatalf("Trivy image config scan failed: %v; output: %s", err, output)
	}
	var report struct {
		Results []struct {
			Target            string `json:"Target"`
			Misconfigurations []struct {
				ID          string `json:"ID"`
				AVDID       string `json:"AVDID"`
				Title       string `json:"Title"`
				Description string `json:"Description"`
				Severity    string `json:"Severity"`
			} `json:"Misconfigurations"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(output, &report); err != nil {
		t.Fatalf("Trivy JSON report invalid: %v", err)
	}
	count := 0
	rootUser := false
	severities := make(map[string]int)
	for _, section := range report.Results {
		for _, issue := range section.Misconfigurations {
			if issue.ID == "" && issue.AVDID == "" {
				t.Fatal("misconfiguration without rule identifier")
			}
			if issue.Severity == "" {
				t.Fatal("misconfiguration without severity")
			}
			severities[issue.Severity]++
			count++
			details := strings.ToLower(issue.Title + " " + issue.Description + " " + issue.ID + " " + issue.AVDID)
			if strings.Contains(details, "non-root") || strings.Contains(details, "root user") || strings.Contains(details, "ds-0002") || strings.Contains(details, "ds002") {
				rootUser = true
			}
		}
	}
	if count == 0 {
		t.Fatal("Trivy detected zero image configuration issues; cannot mark Task 3 complete")
	}
	if !rootUser {
		t.Log("NOTE: no root-user rule identified in this scan; other image misconfigurations were found")
	}
	t.Logf("PASS: real Trivy image config scan found %d misconfigurations in %s, severities=%v", count, image, severities)
	t.Log("Image was never executed or built; scanning only its public registry metadata/configuration")
}
