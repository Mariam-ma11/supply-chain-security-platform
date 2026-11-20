package server

import (
	"net/http"
	"scanova/backend/internal/config"
	"testing"
)

func TestDevUserBindsLoopback(t *testing.T) {
	cfg := config.Config{Environment: "development", Port: "8080", DevUserID: "e0c4fc16-cdb1-4636-a17b-8ca00d457b22"}
	if addr := New(cfg, http.NewServeMux()).Addr; addr != "127.0.0.1:8080" {
		t.Fatalf("unexpected dev address %s", addr)
	}
}
