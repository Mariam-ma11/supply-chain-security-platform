// Package m1risk supplies an explicitly provisional M1 integration risk snapshot.
// This is NOT the M6 final risk-scoring policy and is not a CVSS score.
package m1risk

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Finding is deliberately limited to non-sensitive aggregate fields.
type Finding struct {
	Severity    string
	ScannerType string
}
type CoverageTask struct {
	ScannerType string
	Status      string
}

type Assessment struct {
	Score   *float64
	Level   string
	Summary json.RawMessage
}

// Build counts observed findings (including UNKNOWN) and reports incomplete
// coverage. Score is a PROVISIONAL known-finding exposure index, not a security
// guarantee. It must be replaced by the M6-approved final scoring model.
func Build(findings []Finding, tasks []CoverageTask, scanStatus string, now time.Time) (Assessment, error) {
	if len(tasks) == 0 {
		return Assessment{}, fmt.Errorf("scan has no tasks")
	}
	if scanStatus != "completed" && scanStatus != "partial" && scanStatus != "failed" {
		return Assessment{}, fmt.Errorf("scan is not terminal")
	}
	counts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0}
	scannerCounts := make(map[string]int)
	knownIndex := 0
	for _, f := range findings {
		level := strings.ToLower(strings.TrimSpace(f.Severity))
		if _, ok := counts[level]; !ok {
			level = "unknown"
		}
		counts[level]++
		scanner := strings.ToLower(strings.TrimSpace(f.ScannerType))
		if scanner == "" {
			scanner = "unspecified"
		}
		scannerCounts[scanner]++
		switch level {
		case "critical":
			knownIndex += 10
		case "high":
			knownIndex += 5
		case "medium":
			knownIndex += 2
		case "low":
			knownIndex++
		}
	}
	completed, partial, failed := 0, 0, 0
	taskStatus := make(map[string]string)
	for _, t := range tasks {
		switch t.Status {
		case "completed":
			completed++
		case "partial":
			partial++
		case "failed", "cancelled", "timed_out":
			failed++
		default:
			return Assessment{}, fmt.Errorf("non-terminal scanner task")
		}
		scanner := strings.ToLower(strings.TrimSpace(t.ScannerType))
		if scanner == "" {
			return Assessment{}, fmt.Errorf("scanner type missing")
		}
		taskStatus[scanner] = t.Status
	}
	if knownIndex > 100 {
		knownIndex = 100
	}
	var score *float64
	if completed+partial > 0 {
		s := float64(knownIndex)
		score = &s
	}
	level := "UNKNOWN"
	for _, candidate := range []string{"critical", "high", "medium", "low", "info"} {
		if counts[candidate] > 0 {
			level = strings.ToUpper(candidate)
			break
		}
	}
	provisional := failed > 0 || partial > 0 || counts["unknown"] > 0 || scanStatus != "completed"
	state := "known_findings_only"
	if provisional {
		state = "provisional_incomplete"
	}
	if score == nil {
		state = "not_scored_no_successful_scanner"
	}
	summary := map[string]any{
		"schema_version":  "depscope.m1.risk.v1",
		"policy":          "M1_PROVISIONAL_KNOWN_FINDING_EXPOSURE_INDEX",
		"score_status":    state,
		"score_semantics": "Capped weighted count of known severity findings; NOT CVSS, not probability, and NOT a safety guarantee; M6 final policy pending",
		"weights":         map[string]int{"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0, "unknown": 0},
		"severity_counts": counts, "total_findings": len(findings), "findings_by_scanner": scannerCounts,
		"scanner_task_statuses": taskStatus,
		"coverage":              map[string]any{"tasks_total": len(tasks), "completed": completed, "partial": partial, "failed": failed, "unclassified_findings": counts["unknown"], "scan_status": scanStatus},
		"warning":               "UNKNOWN findings are not treated as safe. Inspect unclassified findings and incomplete scans before making security decisions.",
		"evaluated_at":          now.UTC().Format(time.RFC3339),
	}
	payload, err := json.Marshal(summary)
	if err != nil {
		return Assessment{}, err
	}
	return Assessment{Score: score, Level: level, Summary: payload}, nil
}
