package router

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"scanova/backend/internal/config"
	"testing"
)

func TestReadiness(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, tt := range []struct {
		name  string
		check func(context.Context) error
		want  int
	}{
		{"nil", nil, 503},
		{"down", func(context.Context) error { return errors.New("offline") }, 503},
		{"up", func(context.Context) error { return nil }, 200},
	} {
		t.Run(tt.name, func(t *testing.T) {
			router := NewWithReadiness(config.Config{AllowedOrigins: []string{"http://localhost:5173"}}, logger, tt.check)
			rr := httptest.NewRecorder()
			router.ServeHTTP(rr, httptest.NewRequest("GET", "/ready", nil))
			if rr.Code != tt.want {
				t.Fatalf("got %d, want %d", rr.Code, tt.want)
			}
		})
	}
}
