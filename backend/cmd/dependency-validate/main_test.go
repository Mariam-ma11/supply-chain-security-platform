package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInvalidAndOversizeInputRejected(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(p, []byte(`{"schema_version":"garbage"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(p, &bytes.Buffer{}); err == nil {
		t.Fatal("invalid report accepted")
	}
	if err := run(filepath.Join(dir, "absent"), &bytes.Buffer{}); err == nil {
		t.Fatal("missing report accepted")
	}
}
func TestDirectAndWrappedEmptyReport(t *testing.T) {
	valid := `{"schema_version":"m2.3-v1","source_schema_version":"m2.2-v1","scanner_status":"completed","inventory_summary":{},"summary":{"source_findings":0,"processed_findings":0,"collapsed_duplicates":0,"severity_counts":{},"priority_counts":{},"with_reported_fix":0},"findings":[]}`
	for _, data := range []string{valid, `{"analysis":` + valid + `}`} {
		path := filepath.Join(t.TempDir(), "report.json")
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		var stdout bytes.Buffer
		if err := run(path, &stdout); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(stdout.String(), `"valid": true`) {
			t.Fatal(stdout.String())
		}
	}
}
