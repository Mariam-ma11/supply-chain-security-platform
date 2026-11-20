package config

import (
	"strings"
	"testing"
)

func TestM16RejectWeakToken(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("DEPSCOPE_DEMO_API_TOKEN", "short")
	if _, err := Load(); err == nil {
		t.Fatal("short demo token accepted")
	}
}
func TestM16RealScanRequiresToken(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("DEPSCOPE_DEV_USER_ID", "e0c4fc16-cdb1-4636-a17b-8ca00d457b22")
	t.Setenv("DEPSCOPE_REAL_SCAN_ENABLED", "true")
	t.Setenv("DEPSCOPE_DEMO_API_TOKEN", "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "DEPSCOPE_DEMO_API_TOKEN") {
		t.Fatalf("real scan must require token: %v", err)
	}
}
func TestM16TokenForbiddenProduction(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("DATABASE_URL", "postgres://example.local/depscope")
	t.Setenv("ALLOWED_ORIGINS", "https://depscope.example")
	t.Setenv("DEPSCOPE_DEV_USER_ID", "")
	t.Setenv("DEPSCOPE_DEMO_API_TOKEN", strings.Repeat("x", 64))
	if _, err := Load(); err == nil {
		t.Fatal("demo token allowed in production")
	}
}
