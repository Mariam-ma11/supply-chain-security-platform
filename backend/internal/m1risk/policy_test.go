package m1risk

import (
	"encoding/json"
	"testing"
	"time"
)

func TestRealSummaryCountsAndUnknown(t *testing.T) {
	rows := make([]Finding, 0, 66)
	for n, severity := range map[string]int{"critical": 9, "high": 5, "low": 2, "unknown": 50} {
		for i := 0; i < severity; i++ {
			rows = append(rows, Finding{Severity: n, ScannerType: "dependency"})
		}
	}
	a, err := Build(rows, []CoverageTask{{"dependency", "completed"}, {"container", "completed"}, {"sbom", "completed"}, {"secret", "completed"}}, "completed", time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if a.Level != "CRITICAL" || a.Score == nil || *a.Score != 100 {
		t.Fatalf("bad result %#v", a)
	}
	var data struct {
		SeverityCounts map[string]int `json:"severity_counts"`
		Coverage       struct {
			Unclassified int `json:"unclassified_findings"`
		} `json:"coverage"`
		ScoreStatus string `json:"score_status"`
	}
	if err := json.Unmarshal(a.Summary, &data); err != nil {
		t.Fatal(err)
	}
	if data.SeverityCounts["unknown"] != 50 || data.ScoreStatus != "provisional_incomplete" || data.Coverage.Unclassified != 50 {
		t.Fatalf("unknown lost: %#v", data)
	}
}
func TestMissingTasksAndMockNeverScored(t *testing.T) {
	_, err := Build(nil, nil, "completed", time.Now())
	if err == nil {
		t.Fatal("missing tasks allowed")
	}
	_, err = Build(nil, []CoverageTask{{"dependency", "running"}}, "completed", time.Now())
	if err == nil {
		t.Fatal("unfinished task allowed")
	}
	_, err = Build(nil, []CoverageTask{{"dependency", "completed"}}, "running", time.Now())
	if err == nil {
		t.Fatal("unfinished scan allowed")
	}
}
func TestPartialAndAllFailed(t *testing.T) {
	a, err := Build([]Finding{{Severity: "UNKNOWN", ScannerType: "dependency"}}, []CoverageTask{{"dependency", "failed"}}, "failed", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if a.Score != nil || a.Level != "UNKNOWN" {
		t.Fatal("all failed must not score")
	}
	b, err := Build([]Finding{{Severity: "HIGH", ScannerType: "dependency"}}, []CoverageTask{{"dependency", "completed"}, {"secret", "failed"}}, "partial", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if b.Score == nil || *b.Score != 5 {
		t.Fatal("partial known-finding index incorrect")
	}
}
