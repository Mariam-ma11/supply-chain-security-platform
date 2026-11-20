package server

import (
	"net/http"
	"scanova/backend/internal/config"
	"testing"
	"time"
)

func TestServerSettings(t *testing.T) {
	cfg := config.Config{Port: "8080", ReadTimeout: 10 * time.Second, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	s := New(cfg, http.NewServeMux())
	if s.Addr != ":8080" || s.ReadTimeout != 10*time.Second || s.ReadHeaderTimeout != 5*time.Second || s.WriteTimeout != 30*time.Second || s.IdleTimeout != 60*time.Second {
		t.Fatalf("unexpected server settings: %+v", s)
	}
}
