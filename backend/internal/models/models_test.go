package models

import (
	"os"
	"strings"
	"testing"
)

func TestTableNames(t *testing.T) {
	tests := []struct{ name, actual string }{
		{"users", (User{}).TableName()},
		{"projects", (Project{}).TableName()},
		{"scans", (Scan{}).TableName()},
		{"scan_tasks", (ScanTask{}).TableName()},
		{"components", (Component{}).TableName()},
		{"findings", (Finding{}).TableName()},
		{"sbom_documents", (SBOMDocument{}).TableName()},
		{"risk_assessments", (RiskAssessment{}).TableName()},
	}
	for _, tt := range tests {
		if tt.name != tt.actual {
			t.Errorf("expected %s, got %s", tt.name, tt.actual)
		}
	}
}

func TestSQLEightTablesDefined(t *testing.T) {
	sql, err := os.ReadFile("../../migrations/000001_initial_schema.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"users", "projects", "scans", "scan_tasks", "components", "findings", "sbom_documents", "risk_assessments"} {
		if !strings.Contains(string(sql), "CREATE TABLE "+name+" (") {
			t.Errorf("SQL migration missing table %s", name)
		}
	}
}
