//go:build integration

package orchestrator

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"testing"

	"scanova/backend/internal/models"
	"scanova/backend/pkg/scannercontract"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestM15RealResultsPersistAtomically(t *testing.T) {
	dsn := os.Getenv("M1_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set M1_TEST_DATABASE_URL to a disposable scanova_test DB")
	}
	u, err := url.Parse(dsn)
	if err != nil || path.Base(u.Path) != "scanova_test" {
		t.Fatal("integration test only runs on DB named scanova_test")
	}
	dir, err := filepath.Abs("../../migrations")
	if err != nil {
		t.Fatal(err)
	}
	mig, err := migrate.New("file://"+filepath.ToSlash(dir), dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err = mig.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		t.Fatal(err)
	}
	_, _ = mig.Close()
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	tx := db.Begin()
	defer tx.Rollback()
	owner := models.User{Email: "m15-integration-" + t.Name() + "@depscope.test"}
	if err = tx.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	project := models.Project{OwnerID: owner.ID, Name: "DEPSCOPE Test", RepositoryURL: "https://github.com/owner/target", DefaultBranch: "main"}
	if err = tx.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	scan := models.Scan{ProjectID: project.ID, Status: "pending"}
	if err = tx.Create(&scan).Error; err != nil {
		t.Fatal(err)
	}
	repo := NewRealPostgresStore(tx, t.TempDir())
	if _, err = repo.Prepare(context.Background(), "00000000-0000-4000-8000-000000000002", scan.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-owner accepted: %v", err)
	}
	ids, err := repo.Prepare(context.Background(), owner.ID, scan.ID)
	if err != nil || len(ids) != 4 {
		t.Fatalf("prepare: %d %v", len(ids), err)
	}
	for _, id := range ids {
		task, _, e := repo.Claim(context.Background(), id)
		if e != nil {
			t.Fatal(e)
		}
		typ := scannercontract.ScannerType(task.ScannerType)
		result := scannercontract.Result{ContractVersion: scannercontract.ContractVersion, ScanID: scan.ID, ScannerType: typ,
			Status: scannercontract.Completed, Findings: []scannercontract.Finding{}, Errors: []scannercontract.ScanError{}}
		if typ == scannercontract.Secret {
			result.Findings = append(result.Findings, scannercontract.Finding{ID: "fingerprint", Title: "Potential secret: test", Severity: scannercontract.High,
				Category: "secret", EvidenceRedacted: "[REDACTED]"})
		}
		if typ == scannercontract.SBOM {
			root := filepath.Join(repo.artifactsDir, scan.ID)
			if err = os.MkdirAll(root, 0700); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(root, "bom.cdx.json"), []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`), 0600); err != nil {
				t.Fatal(err)
			}
			result.SBOM = &scannercontract.SBOMArtifact{Format: "cyclonedx-json", Version: "1.6", RelativePath: filepath.Join(scan.ID, "bom.cdx.json")}
			result.Components = []scannercontract.Component{{Name: "lib", Version: "1.0", PURL: "pkg:golang/test/lib@1.0"}}
		}
		if e = repo.FinishWithResult(context.Background(), id, "completed", "", &result); e != nil {
			t.Fatal(e)
		}
	}
	var stored models.Scan
	if err = tx.First(&stored, "id = ?", scan.ID).Error; err != nil || stored.Status != "completed" || stored.ExecutionMode != "real" {
		t.Fatalf("scan: %+v %v", stored, err)
	}
	var findings []models.Finding
	if err = tx.Where("scan_id = ?", scan.ID).Find(&findings).Error; err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].EvidenceRedacted == nil || *findings[0].EvidenceRedacted != "[REDACTED]" {
		t.Fatal("secret findings were not sanitized")
	}
	var docs []models.SBOMDocument
	if err = tx.Where("scan_id = ?", scan.ID).Find(&docs).Error; err != nil || len(docs) != 1 || docs[0].SHA256 == nil {
		t.Fatalf("artifact metadata missing %+v %v", docs, err)
	}
}
