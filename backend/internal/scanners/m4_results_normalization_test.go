package scanners

import (
	"encoding/json"
	"strings"
	"testing"
)

// M4 Task 3: verify Gitleaks output is normalized into safe DEPSCOPE findings.
func TestM4NormalizationMapsMultipleFindings(t *testing.T) {
	const secretA = "M4_FAKE_API_SECRET_FOR_TEST_ONLY_111"
	const secretB = "M4_FAKE_API_SECRET_FOR_TEST_ONLY_222"
	raw := []byte(`[
      {"RuleID":"generic-api-key", "Description":"Synthetic key detected",
       "File":"config/dev.env", "StartLine":12, "Fingerprint":"m4-fingerprint-1",
       "Secret":"` + secretA + `", "Match":"API_KEY=` + secretA + `", "Line":"API_KEY=` + secretA + `",
       "Author":"Synthetic QA", "Commit":"test-commit-1"},
      {"RuleID":"generic-api-key", "Description":"Another synthetic key detected",
       "File":"config/service.env", "StartLine":28, "Fingerprint":"m4-fingerprint-2",
       "Secret":"` + secretB + `", "Match":"TOKEN=` + secretB + `", "Line":"TOKEN=` + secretB + `"}
    ]`)

	findings, err := parseGitleaks(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("want 2 normalized findings, got %d", len(findings))
	}

	seenIDs := map[string]bool{}
	for _, f := range findings {
		if f.ID == "" || f.Title == "" || f.Category == "" || !f.Severity.Valid() {
			t.Fatalf("missing required normalized fields: %+v", f)
		}
		if f.FilePath == "" || f.LineNumber <= 0 {
			t.Fatalf("file location was lost during normalization: %+v", f)
		}
		if f.EvidenceRedacted != "[REDACTED]" {
			t.Fatal("expected redacted evidence marker")
		}
		if seenIDs[f.ID] {
			t.Fatal("distinct findings have duplicate normalized IDs")
		}
		seenIDs[f.ID] = true
	}

	normalized, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	text := string(normalized)
	for _, forbidden := range []string{secretA, secretB, "API_KEY=", "TOKEN="} {
		if strings.Contains(text, forbidden) {
			t.Fatal("raw secret content leaked into normalized findings")
		}
	}
	t.Log("PASS: 2 findings normalized with locations, valid fields, distinct IDs and redacted evidence")
}

func TestM4NormalizationHandlesEmptyAndInvalidReports(t *testing.T) {
	for _, raw := range [][]byte{nil, []byte(""), []byte("[]")} {
		findings, err := parseGitleaks(raw)
		if err != nil || len(findings) != 0 {
			t.Fatalf("clean report should have no findings: %v, %+v", err, findings)
		}
	}
	if _, err := parseGitleaks([]byte("{broken-json")); err == nil {
		t.Fatal("malformed Gitleaks JSON must be rejected")
	}
	t.Log("PASS: empty reports accepted and malformed JSON rejected")
}
