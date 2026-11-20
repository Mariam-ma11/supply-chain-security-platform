//go:build integration

package router

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"scanova/backend/internal/config"
	"scanova/backend/internal/database"
	"scanova/backend/internal/models"
	"scanova/backend/internal/store"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
)

// Runs only with -tags=integration and a disposable database named scanova_test.
func TestM13EndToEndSQL(t *testing.T) {
	dsn := os.Getenv("M1_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set M1_TEST_DATABASE_URL for disposable DB")
	}
	u, err := url.Parse(dsn)
	if err != nil || path.Base(u.Path) != "scanova_test" {
		t.Fatal("integration tests require a disposable scanova_test database")
	}
	migrations, err := filepath.Abs("../../migrations")
	if err != nil {
		t.Fatal(err)
	}
	migration, err := migrate.New("file://"+filepath.ToSlash(migrations), dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := migration.Up(); err != nil && err != migrate.ErrNoChange {
		t.Fatal(err)
	}
	_, _ = migration.Close()
	conn, err := database.Open(context.Background(), config.Config{DatabaseURL: dsn, DBMaxOpenConns: 5, DBMaxIdleConns: 2, DBConnectTimeout: 5 * time.Second, DBConnMaxLifetime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tx := conn.DB.Begin()
	defer tx.Rollback()
	first := models.User{Email: "m13-first@depscope.test"}
	second := models.User{Email: "m13-second@depscope.test"}
	if err := tx.Create(&first).Error; err != nil {
		t.Fatal(err)
	}
	if err := tx.Create(&second).Error; err != nil {
		t.Fatal(err)
	}
	repo := store.NewPostgres(tx)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	r := NewWithRepository(config.Config{Environment: "development", AllowedOrigins: []string{"http://localhost:5173"}, DevUserID: first.ID}, logger, conn.Check, repo)
	call := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		r.ServeHTTP(rec, req)
		return rec
	}
	rec := call("POST", "/api/v1/projects", `{"name":"DEPSCOPE","repository_url":"https://github.com/org/repo"}`)
	if rec.Code != 201 {
		t.Fatalf("create project %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Project models.Project `json:"project"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Project.OwnerID != first.ID {
		t.Fatal("wrong owner")
	}
	rec = call("POST", "/api/v1/projects/"+created.Project.ID+"/scans", `{}`)
	if rec.Code != 202 {
		t.Fatalf("create scan %d %s", rec.Code, rec.Body.String())
	}
	var scanResponse struct {
		Scan models.Scan `json:"scan"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &scanResponse); err != nil {
		t.Fatal(err)
	}
	rec = call("GET", "/api/v1/scans/"+scanResponse.Scan.ID+"/findings", "")
	if rec.Code != 200 {
		t.Fatalf("list findings %d", rec.Code)
	}
	// A different owner cannot read someone else's project or scan.
	other := NewWithRepository(config.Config{Environment: "development", AllowedOrigins: []string{"http://localhost:5173"}, DevUserID: second.ID}, logger, conn.Check, repo)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/projects/"+created.Project.ID, nil)
	out := httptest.NewRecorder()
	other.ServeHTTP(out, req)
	if out.Code != 404 {
		t.Fatalf("cross-owner project leaked: %d", out.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/scans/"+scanResponse.Scan.ID, nil)
	out = httptest.NewRecorder()
	other.ServeHTTP(out, req)
	if out.Code != 404 {
		t.Fatalf("cross-owner scan leaked: %d", out.Code)
	}
}
