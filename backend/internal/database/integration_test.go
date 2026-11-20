//go:build integration

package database

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"scanova/backend/internal/config"
	"scanova/backend/internal/models"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
)

func TestPostgresSchemaIntegration(t *testing.T) {
	dsn := os.Getenv("M1_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("M1_TEST_DATABASE_URL not set")
	}
	parsed, parseErr := url.Parse(dsn)
	if parseErr != nil || path.Base(parsed.Path) != "scanova_test" {
		t.Fatal("integration tests only run against a dedicated scanova_test DB")
	}
	migrationDir, err := filepath.Abs("../../migrations")
	if err != nil {
		t.Fatal(err)
	}
	m, err := migrate.New("file://"+filepath.ToSlash(migrationDir), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.Close() }()
	if err = m.Up(); err != nil && err != migrate.ErrNoChange {
		t.Fatal(err)
	}
	c, err := Open(context.Background(), config.Config{DatabaseURL: dsn, DBMaxOpenConns: 5, DBMaxIdleConns: 2, DBConnectTimeout: 5 * time.Second, DBConnMaxLifetime: 30 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tx := c.DB.Begin()
	defer tx.Rollback()
	user := models.User{Email: "m12-integration-" + t.Name() + "@example.test"}
	if err = tx.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	project := models.Project{OwnerID: user.ID, Name: "Test Repo", RepositoryURL: "https://example.test/repo.git", DefaultBranch: "main"}
	if err = tx.Create(&project).Error; err != nil {
		t.Fatalf("create project: %v", err)
	}
	scan := models.Scan{ProjectID: project.ID, Status: "pending"}
	if err = tx.Create(&scan).Error; err != nil {
		t.Fatalf("create scan: %v", err)
	}
	task := models.ScanTask{ScanID: scan.ID, ScannerType: "dependency", Status: "pending"}
	if err = tx.Create(&task).Error; err != nil {
		t.Fatalf("create scan task: %v", err)
	}
	comp := models.Component{ScanID: scan.ID, Name: "example-lib", Version: "1.0.0"}
	if err = tx.Create(&comp).Error; err != nil {
		t.Fatalf("create component: %v", err)
	}
	f := models.Finding{ScanID: scan.ID, ScannerType: "dependency", Title: "test finding", Category: "vulnerability", Severity: "HIGH"}
	if err = tx.Create(&f).Error; err != nil {
		t.Fatalf("create finding: %v", err)
	}
	sbom := models.SBOMDocument{ScanID: scan.ID, Format: "cyclonedx-json", SpecVersion: "1.5", RelativePath: "sbom.json"}
	if err = tx.Create(&sbom).Error; err != nil {
		t.Fatalf("create sbom: %v", err)
	}
	risk := models.RiskAssessment{ScanID: scan.ID, RiskLevel: "UNKNOWN", Summary: json.RawMessage(`{}`)}
	if err = tx.Create(&risk).Error; err != nil {
		t.Fatalf("create risk: %v", err)
	}
	var count int64
	if err = tx.Model(&models.Finding{}).Where("scan_id = ?", scan.ID).Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("findings count=%d error=%v", count, err)
	}
}
