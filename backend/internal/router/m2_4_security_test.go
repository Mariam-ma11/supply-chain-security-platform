package router

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"scanova/backend/internal/config"
	"scanova/backend/internal/store"
	"strings"
	"testing"
)

type analysisMockRepo struct{ store.Repository }

func (analysisMockRepo) GetDependencyAnalysis(_ context.Context, _, _ string) (json.RawMessage, error) {
	return json.RawMessage(`{"schema_version":"m2.3-v1","summary":{"processed_findings":1}}`), nil
}
func TestM24EndpointProtectedAndReturnsAnalysis(t *testing.T) {
	cfg := config.Config{Environment: "development", DevUserID: "e0c4fc16-cdb1-4636-a17b-8ca00d457b22", DemoAPIToken: "test-secret-at-least-thirty-two-characters", RateLimitPerMinute: 120, AllowedOrigins: []string{"http://localhost:5173"}}
	r := NewWithRepository(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, analysisMockRepo{})
	path := "/api/v1/scans/e0c4fc16-cdb1-4636-a17b-8ca00d457b22/dependency-analysis"
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	if w.Code != 401 {
		t.Fatalf("unauthorized response: %d", w.Code)
	}
	w = httptest.NewRecorder()
	req := httptest.NewRequest("GET", path, nil)
	req.Header.Set("Authorization", "Bearer "+cfg.DemoAPIToken)
	r.ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "m2.3-v1") {
		t.Fatalf("authorized response: %d %s", w.Code, w.Body.String())
	}
}
