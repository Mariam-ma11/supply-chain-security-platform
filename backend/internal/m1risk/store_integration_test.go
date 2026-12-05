//go:build integration

package m1risk

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path"
	"testing"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"scanova/backend/internal/models"
)

func TestPersistRealRiskInsideTransaction(t *testing.T) {
	dsn := os.Getenv("M1_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set M1_TEST_DATABASE_URL to a disposable, migrated scanova_test DB")
	}
	u, err := url.Parse(dsn)
	if err != nil || path.Base(u.Path) != "scanova_test" {
		t.Fatal("integration test only supports DB named scanova_test")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal("db connect failed")
	}
	if !db.Migrator().HasTable("risk_assessments") {
		t.Fatal("apply SQL migrations before running integration test")
	}
	tx := db.WithContext(context.Background()).Begin()
	if tx.Error != nil {
		t.Fatal(tx.Error)
	}
	defer tx.Rollback()
	user := models.User{Email: "m1-risk-bridge-integration@example.invalid"}
	if err := tx.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	project := models.Project{OwnerID: user.ID, Name: "DEPSCOPE M1 Test", RepositoryURL: "https://github.com/org/test", DefaultBranch: "main"}
	if err := tx.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	scan := models.Scan{ProjectID: project.ID, Status: "completed", ExecutionMode: "real"}
	if err := tx.Create(&scan).Error; err != nil {
		t.Fatal(err)
	}
	task := models.ScanTask{ScanID: scan.ID, ScannerType: "dependency", Status: "completed"}
	if err := tx.Create(&task).Error; err != nil {
		t.Fatal(err)
	}
	f := models.Finding{ScanID: scan.ID, ScanTaskID: &task.ID, ScannerType: "dependency", Title: "synthetic test finding", Category: "dependency", Severity: "CRITICAL"}
	if err := tx.Create(&f).Error; err != nil {
		t.Fatal(err)
	}
	if err := Upsert(tx, scan.ID); err != nil {
		t.Fatal(err)
	}
	if err := Upsert(tx, scan.ID); err != nil {
		t.Fatal("idempotent upsert failed:", err)
	}
	var n int64
	if err := tx.Model(&models.RiskAssessment{}).Where("scan_id = ?", scan.ID).Count(&n).Error; err != nil || n != 1 {
		t.Fatalf("risk records=%d err=%v", n, err)
	}
	var row models.RiskAssessment
	if err := tx.Where("scan_id = ?", scan.ID).First(&row).Error; err != nil {
		t.Fatal(err)
	}
	if row.RiskScore == nil || *row.RiskScore != 10 || row.RiskLevel != "CRITICAL" {
		t.Fatalf("bad persisted risk: %+v", row)
	}
	var payload map[string]any
	if err := json.Unmarshal(row.Summary, &payload); err != nil {
		t.Fatalf("invalid stored JSON summary: %v", err)
	}
	mock := models.Scan{ProjectID: project.ID, Status: "completed", ExecutionMode: "mock"}
	if err := tx.Create(&mock).Error; err != nil {
		t.Fatal(err)
	}
	if err := Upsert(tx, mock.ID); err != ErrNotReal {
		t.Fatalf("mock accepted: %v", err)
	}
}
