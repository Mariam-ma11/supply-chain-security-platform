package config

import "testing"

func TestDefaults(t *testing.T) {
	t.Setenv("APP_ENV", "test")
	t.Setenv("HTTP_PORT", "8080")
	t.Setenv("ALLOWED_ORIGINS", "http://localhost:5173")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != "8080" || len(cfg.AllowedOrigins) != 1 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}
func TestInvalidPort(t *testing.T) {
	t.Setenv("HTTP_PORT", "99999")
	if _, err := Load(); err == nil {
		t.Fatal("expected bad port")
	}
}
func TestWildcardOriginRejected(t *testing.T) {
	t.Setenv("HTTP_PORT", "8080")
	t.Setenv("ALLOWED_ORIGINS", "*")
	if _, err := Load(); err == nil {
		t.Fatal("expected invalid CORS origin")
	}
}
