//go:build integration

package maliciouspackage_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"

	"scanova/backend/internal/handlers"
	"scanova/backend/internal/maliciouspackage"
	"scanova/backend/internal/models"
	"scanova/backend/internal/store"
)

func TestM6RealScanRiskPostgresHTTP(t *testing.T) {
	dsn := os.Getenv("M1_TEST_DATABASE_URL")
	u, err := url.Parse(dsn)
	if err != nil || u == nil || path.Base(u.Path) != "scanova_test" {
		t.Fatal("M6 integration requires isolated scanova_test database")
	}
	dir, err := filepath.Abs("../../migrations")
	if err != nil {
		t.Fatal(err)
	}
	migrator, err := migrate.New("file://"+filepath.ToSlash(dir), dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := migrator.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		t.Fatal(err)
	}
	_, _ = migrator.Close()
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	tx := db.Begin()
	if tx.Error != nil {
		t.Fatal(tx.Error)
	}
	defer tx.Rollback()

	owner := models.User{Email: "m6-task5-owner@depscope.test"}
	if err := tx.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	project := models.Project{OwnerID: owner.ID, Name: "M6 Real DB Fixture", RepositoryURL: "https://github.com/example/fixture", DefaultBranch: "main"}
	if err := tx.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	scan := models.Scan{ProjectID: project.ID, Status: "pending"}
	if err := tx.Create(&scan).Error; err != nil {
		t.Fatal(err)
	}
	// Component.Ecosystem is *string in the DEPSCOPE model, not string.
	ecosystem := "npm"
	for _, name := range []string{"raect", "react"} {
		component := models.Component{ScanID: scan.ID, Name: name, Version: "1.0.0", Ecosystem: &ecosystem}
		if err := tx.Create(&component).Error; err != nil {
			t.Fatal(err)
		}
	}
	policy := maliciouspackage.Policy{TrustedPackages: map[string][]string{"npm": {"react"}}}
	now := time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC)
	ranked, err := maliciouspackage.ProcessScan(context.Background(), tx, owner.ID, scan.ID, policy, nil, now)
	if err != nil || len(ranked) != 2 {
		t.Fatalf("M6 process: risks=%d err=%v", len(ranked), err)
	}
	if ranked[0].Assessment.Package.Name != "raect" || ranked[0].Assessment.Score == nil || *ranked[0].Assessment.Score != 25 {
		t.Fatalf("expected 25-point typo signal and evidence-collection priority: %+v", ranked[0])
	}
	if ranked[1].Assessment.Package.Name != "react" || ranked[1].Assessment.Score != nil {
		t.Fatalf("missing metadata must remain UNASSESSED: %+v", ranked[1])
	}
	// Re-running analysis must REPLACE the previous assessment, not duplicate it.
	if _, err := maliciouspackage.ProcessScan(context.Background(), tx, owner.ID, scan.ID, policy, nil, now); err != nil {
		t.Fatal(err)
	}
	var count int64
	if err := tx.Model(&maliciouspackage.StoredRisk{}).Where("scan_id = ?", scan.ID).Count(&count).Error; err != nil || count != 2 {
		t.Fatalf("DB persistence/dedup: count=%d err=%v", count, err)
	}
	otherOwner := "00000000-0000-4000-8000-000000000002"
	if _, err := maliciouspackage.ProcessScan(context.Background(), tx, otherOwner, scan.ID, policy, nil, now); !errors.Is(err, maliciouspackage.ErrScanNotFound) {
		t.Fatalf("cross-owner write was not denied: %v", err)
	}
	gin.SetMode(gin.TestMode)
	h := handlers.New(store.NewPostgres(tx), owner.ID)
	r := gin.New()
	r.GET("/api/v1/scans/:scan_id/package-risks", h.ListPackageRisks)
	query := func(router http.Handler, suffix string, expected int) map[string]json.RawMessage {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/scans/"+scan.ID+"/package-risks"+suffix, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != expected {
			t.Fatalf("HTTP %d want %d: %s", rec.Code, expected, rec.Body.String())
		}
		if expected != http.StatusOK {
			return nil
		}
		var resp map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}
	first := query(r, "?limit=1&offset=0", http.StatusOK)
	if string(first["total"]) != "2" {
		t.Fatalf("wrong HTTP total: %s", first["total"])
	}
	var one []maliciouspackage.RiskAPIItem
	if err := json.Unmarshal(first["risks"], &one); err != nil || len(one) != 1 || one[0].Score == nil || *one[0].Score != 25 {
		t.Fatalf("HTTP risk score: items=%+v err=%v", one, err)
	}
	second := query(r, "?limit=1&offset=1", http.StatusOK)
	var remaining []maliciouspackage.RiskAPIItem
	if err := json.Unmarshal(second["risks"], &remaining); err != nil || len(remaining) != 1 || remaining[0].Score != nil {
		t.Fatalf("HTTP missing-evidence value: items=%+v err=%v", remaining, err)
	}
	other := gin.New()
	other.GET("/api/v1/scans/:scan_id/package-risks", handlers.New(store.NewPostgres(tx), otherOwner).ListPackageRisks)
	query(other, "", http.StatusNotFound)
	t.Logf("PASS: trusted DB components -> M6 scoring -> transactional PostgreSQL -> owner-bound HTTP API; count=%d; pagination & owner isolation verified", count)
	t.Log("Scope: handler and owner-bound DB query tested; production token middleware is checked by separate router tests")
}
