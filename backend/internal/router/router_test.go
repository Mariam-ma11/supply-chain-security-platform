package router

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"scanova/backend/internal/config"
	"strings"
	"testing"
)

func testRouter() http.Handler {
	return New(config.Config{AllowedOrigins: []string{"http://localhost:5173"}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
}
func TestRoutes(t *testing.T) {
	for _, tt := range []struct {
		path string
		code int
		key  string
	}{{"/health", 200, "status"}, {"/api/v1/ping", 200, "message"}, {"/missing", 404, "error"}} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", tt.path, nil)
		testRouter().ServeHTTP(rec, req)
		if rec.Code != tt.code {
			t.Errorf("%s got %d", tt.path, rec.Code)
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if _, ok := body[tt.key]; !ok {
			t.Errorf("%s missing %s", tt.path, tt.key)
		}
		if rec.Header().Get("X-Request-ID") == "" {
			t.Errorf("%s missing request id", tt.path)
		}
	}
}
func TestCORS(t *testing.T) {
	for _, tt := range []struct {
		origin   string
		expected string
	}{{"http://localhost:5173", "http://localhost:5173"}, {"https://evil.example", ""}} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/health", nil)
		req.Header.Set("Origin", tt.origin)
		testRouter().ServeHTTP(rec, req)
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != tt.expected {
			t.Errorf("%s got %q expected %q", tt.origin, got, tt.expected)
		}
	}
}
func TestPreflight(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("OPTIONS", "/api/v1/ping", nil)
	req.Header.Set("Origin", "http://localhost:5173")
	req.Header.Set("Access-Control-Request-Method", "GET")
	testRouter().ServeHTTP(rec, req)
	if rec.Code != 204 {
		t.Errorf("got %d", rec.Code)
	}
}
func TestPostMethodRejected(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/health", strings.NewReader(""))
	testRouter().ServeHTTP(rec, req)
	if rec.Code != 405 {
		t.Errorf("got %d", rec.Code)
	}
}
