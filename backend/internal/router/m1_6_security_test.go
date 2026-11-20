package router

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"scanova/backend/internal/config"
	"scanova/backend/internal/models"
	"scanova/backend/internal/store"
)

// An injected repository is sufficient to register routes; auth must reject
// requests before any method on that repository is called.
type neverRepo struct{ store.Repository }

func (neverRepo) ListProjects(_ context.Context, _ string, _, _ int) ([]models.Project, int64, error) {
	return []models.Project{}, 0, nil
}

func TestM16ProtectedRoutes(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{
		Environment: "development", DevUserID: "e0c4fc16-cdb1-4636-a17b-8ca00d457b22",
		DemoAPIToken:   "test-secret-at-least-thirty-two-characters",
		AllowedOrigins: []string{"http://localhost:5173"}, RateLimitPerMinute: 120,
	}
	r := NewWithRepository(cfg, logger, nil, &neverRepo{})
	routes := []string{"/api/v1/projects", "/api/v1/scans/e0c4fc16-cdb1-4636-a17b-8ca00d457b22/findings"}
	for _, path := range routes {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 401 {
			t.Fatalf("%s without token got %d", path, w.Code)
		}
		if !strings.Contains(w.Body.String(), "UNAUTHORIZED") {
			t.Fatalf("%s did not return machine-readable error", path)
		}
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/health", nil))
	if w.Code != 200 {
		t.Fatalf("health must stay public: %d", w.Code)
	}
	w = httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/v1/projects", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.DemoAPIToken)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("valid token request got %d: %s", w.Code, w.Body.String())
	}
}
func TestM16ProductionNoCRUD(t *testing.T) {
	cfg := config.Config{Environment: "production", AllowedOrigins: []string{"https://depscope.example"}}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	r := NewWithRepository(cfg, logger, nil, &neverRepo{})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/projects", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("production CRUD must fail closed, got %d", w.Code)
	}
}
