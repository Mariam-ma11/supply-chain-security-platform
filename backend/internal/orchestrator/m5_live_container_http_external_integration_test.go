//go:build integration

// M5 external-package HTTP integration test: avoids import cycle with handlers.

package orchestrator_test

import (
	"encoding/json"
	"fmt"
	"github.com/gin-gonic/gin"
	"net/http"
	"net/http/httptest"
	"scanova/backend/internal/handlers"
	"scanova/backend/internal/orchestrator"
	"scanova/backend/internal/store"

	"context"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scanova/backend/internal/models"
	"scanova/backend/internal/scanners"
	"scanova/backend/pkg/scannercontract"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// Real Trivy CLI -> production Go adapter/parser -> orchestrator -> disposable
// PostgreSQL scan/findings tables -> SQL fetch. NO production credentials and
// NO claim of authenticated HTTP API E2E; that remains a distinct verification.
func TestM5LiveTrivyPostgresFindingsHTTPAPI(t *testing.T) {
	dsn := os.Getenv("M1_TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("M1_TEST_DATABASE_URL must point to disposable scanova_test DB")
	}
	u, err := url.Parse(dsn)
	if err != nil || path.Base(u.Path) != "scanova_test" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") {
		t.Fatal("refusing to run against non-local or non-scanova_test database")
	}
	dir, err := filepath.Abs("../../migrations")
	if err != nil {
		t.Fatal(err)
	}
	mig, err := migrate.New("file://"+filepath.ToSlash(dir), dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := mig.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		t.Fatal(err)
	}
	_, _ = mig.Close()

	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	tx := db.Begin()
	if tx.Error != nil {
		t.Fatal(tx.Error)
	}
	defer tx.Rollback()

	owner := models.User{Email: "m5-live-" + t.Name() + "@depscope.test"}
	if err := tx.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	project := models.Project{OwnerID: owner.ID, Name: "DEPSCOPE M5 Trivy Test", RepositoryURL: "https://github.com/owner/test", DefaultBranch: "main"}
	if err := tx.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	scan := models.Scan{ProjectID: project.ID, Status: "pending"}
	if err := tx.Create(&scan).Error; err != nil {
		t.Fatal(err)
	}

	artifactRoot := t.TempDir()
	repo := orchestrator.NewRealPostgresStore(tx, artifactRoot)
	ids, err := repo.Prepare(context.Background(), owner.ID, scan.ID)
	if err != nil || len(ids) != 4 {
		t.Fatalf("prepare failed: tasks=%d err=%v", len(ids), err)
	}
	scannerFindings := 0
	for _, id := range ids {
		task, _, err := repo.Claim(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		typ := scannercontract.ScannerType(task.ScannerType)
		result := scannercontract.Result{ContractVersion: scannercontract.ContractVersion, ScanID: scan.ID, ScannerType: typ, Status: scannercontract.Completed, Findings: []scannercontract.Finding{}, Errors: []scannercontract.ScanError{}}
		switch typ {
		case scannercontract.Container:
			adapter, err := scanners.New(scannercontract.Container, scanners.Config{Runner: scanners.OSRunner{}, ArtifactsDir: t.TempDir(), ContainerImage: "alpine:3.17.1"})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			// Claim returns a models.Scan, NOT the scanner adapter request type.
			// Build the explicit validated scanner contract from the DB scan.
			workspace, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatalf("canonical workspace: %v", err)
			}
			// M5: stage a genuine disposable Git checkout for scanner validation.
			// Keep the scanner's workspace trust check enabled; do not scan arbitrary folders.
			if out, err := exec.Command("git", "init", "--quiet", workspace).CombinedOutput(); err != nil {
				t.Fatalf("could not stage Git checkout: %v; %s", err, out)
			}
			if err := os.WriteFile(filepath.Join(workspace, "README.md"), []byte("# Disposable M5 container scan fixture\n"), 0600); err != nil {
				t.Fatalf("create staged workspace file: %v", err)
			}
			commands := [][]string{
				{"-C", workspace, "add", "README.md"},
				{"-C", workspace, "-c", "user.name=DEPSCOPE Integration", "-c", "user.email=m5-fixture@depscope.test", "commit", "--quiet", "-m", "M5 integration test checkout"},
			}
			for _, args := range commands {
				if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
					t.Fatalf("could not stage Git checkout: %v; %s", err, out)
				}
			}
			if _, err := os.Stat(filepath.Join(workspace, ".git")); err != nil {
				t.Fatalf("staged checkout missing .git: %v", err)
			}
			scanRequest := scannercontract.Request{
				ContractVersion: scannercontract.ContractVersion,
				ScannerType:     scannercontract.Container,
				ScanID:          scan.ID,
				ProjectID:       project.ID,
				WorkspacePath:   workspace,
			}
			live, err := adapter.Run(ctx, scanRequest)
			cancel()
			if err != nil {
				t.Fatalf("real Trivy scanner -> Go adapter failed: %v", err)
			}
			if err := live.Validate(); err != nil {
				t.Fatalf("Trivy result violates contract: %v", err)
			}
			if live.ScanID != scan.ID {
				t.Fatalf("wrong ScanID: %s", live.ScanID)
			}
			scannerFindings = len(live.Findings)
			if scannerFindings < 2 {
				t.Fatalf("real Trivy returned only %d findings", scannerFindings)
			}
			result = live
			t.Logf("real Go Trivy adapter produced %d findings", scannerFindings)
		case scannercontract.Secret:
			result.Findings = append(result.Findings, scannercontract.Finding{ID: "m5-secret", Title: "Synthetic secret", Severity: scannercontract.High, Category: "secret", EvidenceRedacted: "[REDACTED]"})
		case scannercontract.SBOM:
			// Satisfy the existing four-scanner workflow on a canonical, safe temp path.
			// This is test-only metadata; the container scanner is the real Trivy CLI.
			root := filepath.Join(artifactRoot, scan.ID)
			if err := os.MkdirAll(root, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "bom.cdx.json"), []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`), 0600); err != nil {
				t.Fatal(err)
			}
			result.SBOM = &scannercontract.SBOMArtifact{Format: "cyclonedx-json", Version: "1.6", RelativePath: filepath.Join(scan.ID, "bom.cdx.json")}
			result.Components = []scannercontract.Component{{Name: "lib", Version: "1.0", PURL: "pkg:golang/test/lib@1.0"}}
		}
		if err := repo.FinishWithResult(context.Background(), id, "completed", "", &result); err != nil {
			t.Fatalf("persist scanner %s: %v", typ, err)
		}
	}

	var stored models.Scan
	if err := tx.First(&stored, "id = ?", scan.ID).Error; err != nil || stored.Status != "completed" || stored.ExecutionMode != "real" {
		t.Fatalf("scan did not finish correctly: %+v err=%v", stored, err)
	}
	var findings []models.Finding
	if err := tx.Where("scan_id = ? AND scanner_type = ?", scan.ID, string(scannercontract.Container)).Find(&findings).Error; err != nil {
		t.Fatal(err)
	}
	if len(findings) != scannerFindings {
		t.Fatalf("database lost/doubled Trivy findings: adapter=%d DB=%d", scannerFindings, len(findings))
	}
	var cves, configs int
	risks := map[string]int{}
	fingerprintSet := map[string]bool{}
	for _, f := range findings {
		if f.ScanID != scan.ID || f.ScannerType != string(scannercontract.Container) || f.Fingerprint == nil || *f.Fingerprint == "" || f.ScanTaskID == nil {
			t.Fatalf("missing persisted scan/scanner/fingerprint/task attribution: %+v", f)
		}
		if fingerprintSet[*f.Fingerprint] {
			t.Fatalf("duplicate persisted fingerprint %s", *f.Fingerprint)
		}
		fingerprintSet[*f.Fingerprint] = true
		if f.VulnerabilityID != nil && strings.HasPrefix(*f.VulnerabilityID, "CVE-") {
			cves++
		}
		if strings.Contains(strings.ToLower(f.Category), "misconfig") {
			configs++
			risks[strings.ToUpper(f.Severity)]++
			if f.FilePath == nil || *f.FilePath == "" {
				t.Fatalf("misconfiguration target missing: %+v", f)
			}
		}
		if f.EvidenceRedacted != nil && *f.EvidenceRedacted != "[REDACTED]" {
			t.Fatal("unsafe persisted evidence")
		}
	}
	if cves == 0 || configs == 0 {
		t.Fatalf("real scan did not persist both CVEs and image misconfigs: CVE=%d config=%d", cves, configs)
	}
	t.Logf("PASS: real Trivy -> Go adapter -> PostgreSQL -> SQL read: findings=%d CVEs=%d misconfigurations=%d severity=%v", len(findings), cves, configs, risks)
	// External-package M5 E2E: test the REAL findings Handler via its REAL
	// PostgreSQL store in the very same transaction containing the Trivy scan.
	// Authentication middleware itself is a separate router-level concern.
	gin.SetMode(gin.TestMode)
	httpRepo := store.NewPostgres(tx)
	ownerRouter := gin.New()
	ownerRouter.GET("/api/v1/scans/:scan_id/findings", handlers.New(httpRepo, owner.ID).ListFindings)
	type apiResponse struct {
		ScanID   string           `json:"scan_id"`
		Findings []models.Finding `json:"findings"`
		Total    int64            `json:"total"`
		Limit    int              `json:"limit"`
		Offset   int              `json:"offset"`
	}
	queryFindings := func(r http.Handler, path string, code int) apiResponse {
		t.Helper()
		recorder := httptest.NewRecorder()
		r.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != code {
			t.Fatalf("HTTP code=%d want=%d path=%s body=%s", recorder.Code, code, path, recorder.Body.String())
		}
		if code != http.StatusOK {
			return apiResponse{}
		}
		var response apiResponse
		if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
			t.Fatalf("invalid findings JSON: %v", err)
		}
		return response
	}
	baseURL := "/api/v1/scans/" + scan.ID + "/findings"
	returned, cveHTTP, configHTTP := 0, 0, 0
	seenFingerprints := map[string]bool{}
	for offset := 0; offset < scannerFindings; offset += 25 {
		page := queryFindings(ownerRouter, fmt.Sprintf("%s?scanner_type=container&limit=25&offset=%d", baseURL, offset), http.StatusOK)
		if page.ScanID != scan.ID || page.Total != int64(scannerFindings) {
			t.Fatalf("wrong scan/total: scan=%s total=%d want=%d", page.ScanID, page.Total, scannerFindings)
		}
		if len(page.Findings) == 0 || len(page.Findings) > 25 {
			t.Fatalf("bad pagination: offset=%d size=%d", offset, len(page.Findings))
		}
		for _, f := range page.Findings {
			if f.ScanID != scan.ID || f.ScannerType != string(scannercontract.Container) || f.Fingerprint == nil || *f.Fingerprint == "" || f.ScanTaskID == nil {
				t.Fatalf("HTTP leaked unrelated/unattributed finding: %+v", f)
			}
			if seenFingerprints[*f.Fingerprint] {
				t.Fatalf("duplicate HTTP finding across pages: %s", *f.Fingerprint)
			}
			seenFingerprints[*f.Fingerprint] = true
			if f.VulnerabilityID != nil && strings.HasPrefix(*f.VulnerabilityID, "CVE-") {
				cveHTTP++
			}
			if strings.Contains(strings.ToLower(f.Category), "misconfig") {
				configHTTP++
			}
		}
		returned += len(page.Findings)
	}
	if returned != scannerFindings || cveHTTP != cves || configHTTP != configs {
		t.Fatalf("HTTP diverged from real persisted Trivy data: total=%d/%d CVE=%d/%d config=%d/%d", returned, scannerFindings, cveHTTP, cves, configHTTP, configs)
	}
	// Compare filtered HTTP results with the actual database totals.
	var highSQL int64
	if err := tx.Model(&models.Finding{}).Where("scan_id = ? AND scanner_type = ? AND severity = ?", scan.ID, string(scannercontract.Container), "HIGH").Count(&highSQL).Error; err != nil {
		t.Fatal(err)
	}
	high := queryFindings(ownerRouter, baseURL+"?scanner_type=container&severity=HIGH&limit=25&offset=0", http.StatusOK)
	if high.Total != highSQL {
		t.Fatalf("HIGH filter: HTTP=%d SQL=%d", high.Total, highSQL)
	}
	for _, finding := range high.Findings {
		if finding.Severity != "HIGH" {
			t.Fatalf("severity filter leaked %s", finding.Severity)
		}
	}
	queryFindings(ownerRouter, baseURL+"?severity=NOT_A_SEVERITY", http.StatusBadRequest)
	// Owner check: real SQL store must return 404 for another valid UUID.
	otherRouter := gin.New()
	otherRouter.GET("/api/v1/scans/:scan_id/findings", handlers.New(httpRepo, "00000000-0000-4000-8000-000000000002").ListFindings)
	queryFindings(otherRouter, baseURL+"?scanner_type=container", http.StatusNotFound)
	t.Logf("PASS: LIVE Trivy -> Go adapter -> PostgreSQL -> REAL findings HTTP handler; findings=%d CVEs=%d misconfigs=%d; pagination, severity filtering, owner isolation verified", returned, cveHTTP, configHTTP)
	t.Log("Scope: real in-process HTTP handler/SQL, but not production token-authentication middleware")
}
