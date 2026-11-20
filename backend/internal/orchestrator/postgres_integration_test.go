//go:build integration

package orchestrator

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"scanova/backend/internal/config"
	"scanova/backend/internal/database"
	"scanova/backend/internal/models"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
)

func TestM14DatabaseLifecycle(t *testing.T) {
	dsn := os.Getenv("M1_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable database named scanova_test")
	}
	parsed, err := url.Parse(dsn)
	if err != nil || path.Base(parsed.Path) != "scanova_test" {
		t.Fatal("requires scanova_test database")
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
	cfg := config.Config{DatabaseURL: dsn, DBMaxOpenConns: 5, DBMaxIdleConns: 2, DBConnectTimeout: 5 * time.Second, DBConnMaxLifetime: time.Minute}
	conn, err := database.Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tx := conn.DB.Begin()
	defer tx.Rollback()
	user := models.User{Email: "m14-integration@depscope.test"}
	if err = tx.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	project := models.Project{OwnerID: user.ID, Name: "Demo", RepositoryURL: "https://github.com/owner/repo", DefaultBranch: "main"}
	if err = tx.Create(&project).Error; err != nil {
		t.Fatal(err)
	}
	scan := models.Scan{ProjectID: project.ID, Status: "pending"}
	if err = tx.Create(&scan).Error; err != nil {
		t.Fatal(err)
	}
	repo := NewPostgresStore(tx)
	if _, err = repo.Prepare(context.Background(), "wrong-owner", scan.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("owner isolation: %v", err)
	}
	ids, err := repo.Prepare(context.Background(), user.ID, scan.ID)
	if err != nil || len(ids) != 4 {
		t.Fatalf("prepare: %d %v", len(ids), err)
	}
	var stored models.Scan
	if err = tx.First(&stored, "id = ?", scan.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.ExecutionMode != "mock" {
		t.Fatalf("execution mode: %q", stored.ExecutionMode)
	}
	for i, id := range ids {
		task, _, claimErr := repo.Claim(context.Background(), id)
		if claimErr != nil || task.Attempt != 1 {
			t.Fatalf("claim: %+v %v", task, claimErr)
		}
		status := "completed"
		code := ""
		if i == 3 {
			status = "failed"
			code = "SCANNER_FAILED"
		}
		if err = repo.Finish(context.Background(), id, status, code); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.First(&stored, "id = ?", scan.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.Status != "partial" || stored.CompletedAt == nil {
		t.Fatalf("final scan: %+v", stored)
	}
	if _, err = repo.Prepare(context.Background(), user.ID, scan.ID); !errors.Is(err, ErrAlreadyScheduled) {
		t.Fatalf("duplicate scan accepted: %v", err)
	}
	var count int64
	if err = tx.Model(&models.ScanTask{}).Where("scan_id = ?", scan.ID).Count(&count).Error; err != nil || count != 4 {
		t.Fatalf("task count: %d %v", count, err)
	}
}
