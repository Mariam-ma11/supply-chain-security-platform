//go:build integration

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	"scanova/backend/internal/models"
	"scanova/backend/internal/scanners"
	"scanova/backend/pkg/scannercontract"
)

func TestM4Phase3PostgresPersistence(t *testing.T) {
	dsn := os.Getenv("M4_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set M4_TEST_DATABASE_URL to a disposable local scanova_test database")
	}
	u, err := url.Parse(dsn)
	if err != nil || u.Path != "/scanova_test" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost" && u.Hostname() != "::1") {
		t.Fatal("only disposable loopback scanova_test is allowed")
	}
	dir, err := filepath.Abs("../../migrations")
	if err != nil {
		t.Fatal(err)
	}
	mig, err := migrate.New("file://"+filepath.ToSlash(dir), dsn)
	if err != nil {
		t.Fatal("migration setup failed")
	}
	if err = mig.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		t.Fatal("migration failed")
	}
	_, _ = mig.Close()
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal("database connection failed")
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal("database handle failed")
	}
	defer sqlDB.Close()
	tx := db.Begin()
	if tx.Error != nil {
		t.Fatal("transaction failed")
	}
	defer tx.Rollback()
	owner := models.User{Email: "m4-phase3-fixture@depscope.test"}
	if tx.Create(&owner).Error != nil {
		t.Fatal("owner insert failed")
	}
	project := models.Project{OwnerID: owner.ID, Name: "M4 test", RepositoryURL: "https://github.com/example/fixture", DefaultBranch: "main"}
	if tx.Create(&project).Error != nil {
		t.Fatal("project insert failed")
	}
	scan := models.Scan{ProjectID: project.ID, Status: "pending"}
	if tx.Create(&scan).Error != nil {
		t.Fatal("scan insert failed")
	}
	repo := NewRealPostgresStore(tx, t.TempDir())
	ctx := context.Background()
	ids, err := repo.Prepare(ctx, owner.ID, scan.ID)
	if err != nil {
		t.Fatal("prepare failed")
	}
	var task models.ScanTask
	for _, id := range ids {
		var row models.ScanTask
		if tx.First(&row, "id = ?", id).Error != nil {
			t.Fatal("task lookup failed")
		}
		if row.ScannerType == "secret" {
			task = row
			break
		}
	}
	if task.ID == "" {
		t.Fatal("secret task missing")
	}
	if _, _, err = repo.Claim(ctx, task.ID); err != nil {
		t.Fatal("claim failed")
	}
	workspace := t.TempDir()
	if os.Mkdir(filepath.Join(workspace, ".git"), 0700) != nil {
		t.Fatal("workspace failed")
	}
	adapter, err := scanners.New(scannercontract.Secret, scanners.Config{Runner: m4ReportRunner{}, ArtifactsDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	result, err := adapter.Run(ctx, scannercontract.Request{ContractVersion: scannercontract.ContractVersion, ScanID: scan.ID, ProjectID: project.ID, ScannerType: scannercontract.Secret, WorkspacePath: workspace})
	if err != nil || len(result.Findings) != 1 {
		t.Fatal("fixture scan failed")
	}
	bad := result
	bad.Findings = append([]scannercontract.Finding(nil), result.Findings...)
	bad.Findings[0].EvidenceRedacted = m4FixtureCanary
	if repo.FinishWithResult(ctx, task.ID, "completed", "", &bad) == nil {
		t.Fatal("unsafe persistence accepted")
	}
	var count int64
	if tx.Model(&models.Finding{}).Where("scan_id = ?", scan.ID).Count(&count).Error != nil || count != 0 {
		t.Fatal("failed transaction stored findings")
	}
	result.Findings = append(result.Findings, result.Findings[0])
	if err = repo.FinishWithResult(ctx, task.ID, "completed", "", &result); err != nil {
		t.Fatal("persistence failed")
	}
	var findings []models.Finding
	if tx.Where("scan_id = ?", scan.ID).Find(&findings).Error != nil || len(findings) != 1 {
		t.Fatal("expected one deduplicated finding")
	}
	f := findings[0]
	if f.ScanTaskID == nil || *f.ScanTaskID != task.ID || f.EvidenceRedacted == nil || *f.EvidenceRedacted != "[REDACTED]" || f.FilePath == nil || *f.FilePath != "src/config.go" {
		t.Fatal("incorrect persisted metadata")
	}
	b, _ := json.Marshal(findings)
	if strings.Contains(string(b), m4FixtureCanary) {
		t.Fatal("raw secret persisted")
	}
}
