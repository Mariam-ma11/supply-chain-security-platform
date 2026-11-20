package config

import "testing"

func TestDevUserNotAllowedInProduction(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("ALLOWED_ORIGINS", "https://depscope.example")
	t.Setenv("DATABASE_URL", "postgres://example.local/depscope")
	t.Setenv("DEPSCOPE_DEV_USER_ID", "e0c4fc16-cdb1-4636-a17b-8ca00d457b22")
	if _, err := Load(); err == nil {
		t.Fatal("production must reject dev identity")
	}
}
