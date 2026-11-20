//go:build integration

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"scanova/backend/internal/models"
	"scanova/backend/internal/store"
	"scanova/backend/internal/vulnerabilityprocessing"
	"scanova/backend/pkg/scannercontract"
	"testing"
)

func TestM24ReportAtomicPersistenceAndOwnerScope(t *testing.T) {
	dsn := os.Getenv("M1_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable scanova_test database")
	}
	u, err := url.Parse(dsn)
	if err != nil || path.Base(u.Path) != "scanova_test" {
		t.Fatal("only scanova_test database permitted")
	}
	dir, err := filepath.Abs("../../migrations")
	if err != nil {
		t.Fatal(err)
	}
	m, err := migrate.New("file://"+filepath.ToSlash(dir), dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		t.Fatal(err)
	}
	_, _ = m.Close()
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	tx := db.Begin()
	defer tx.Rollback()
	owner := models.User{Email: "m24-" + t.Name() + "@depscope.test"}
	if err = tx.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	project := models.Project{OwnerID: owner.ID, Name: "M24", RepositoryURL: "https://github.com/test/m24", DefaultBranch: "main"}
	if err = tx.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	scan := models.Scan{ProjectID: project.ID, Status: "pending"}
	if err = tx.Create(&scan).Error; err != nil {
		t.Fatal(err)
	}
	resultStore := NewRealPostgresStore(tx, t.TempDir())
	ids, err := resultStore.Prepare(context.Background(), owner.ID, scan.ID)
	if err != nil || len(ids) != 4 {
		t.Fatalf("prepare %v", err)
	}
	var depTaskID string
	for _, id := range ids {
		var task models.ScanTask
		if err = tx.Where("id=?", id).First(&task).Error; err != nil {
			t.Fatal(err)
		}
		if task.ScannerType == string(scannercontract.Dependency) {
			depTaskID = id
			break
		}
	}
	dep, _, err := resultStore.Claim(context.Background(), depTaskID)
	if err != nil {
		t.Fatal(err)
	}
	report := vulnerabilityprocessing.Report{SchemaVersion: vulnerabilityprocessing.SchemaVersion, Findings: []vulnerabilityprocessing.ProcessedFinding{{ID: "stable", PackageName: "example.com/lib", InstalledVersion: "1.0", Severity: scannercontract.High}}}
	payload, _ := json.Marshal(report)
	result := scannercontract.Result{ContractVersion: scannercontract.ContractVersion, ScanID: scan.ID, ScannerType: scannercontract.Dependency, Status: scannercontract.Completed,
		Findings: []scannercontract.Finding{{ID: "stable", Title: "Test vulnerability", Category: "dependency", Severity: scannercontract.High, PackageName: "example.com/lib", InstalledVersion: "1.0"}}, Errors: []scannercontract.ScanError{}, DependencyAnalysis: payload}
	if err = resultStore.FinishWithResult(context.Background(), dep.ID, "completed", "", &result); err != nil {
		t.Fatal(err)
	}
	repo := store.NewPostgres(tx)
	stored, err := repo.GetDependencyAnalysis(context.Background(), owner.ID, scan.ID)
	if err != nil || len(stored) == 0 {
		t.Fatalf("analysis missing %v", err)
	}
	if _, err = repo.GetDependencyAnalysis(context.Background(), "f3a94718-0a22-4832-8aee-89a1c335692c", scan.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-owner access: %v", err)
	}
	findings, total, err := repo.ListFindings(context.Background(), owner.ID, scan.ID, store.FindingFilter{ScannerType: "dependency", Limit: 10})
	if err != nil || total != 1 || len(findings) != 1 {
		t.Fatalf("findings %d %v", total, err)
	}
}
