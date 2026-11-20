package config

import "testing"

func TestDatabaseDefaults(t *testing.T) {
	t.Setenv("APP_ENV", "test")
	t.Setenv("DATABASE_URL", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DBMaxOpenConns != 15 || cfg.DBMaxIdleConns != 5 {
		t.Fatalf("unexpected pools %+v", cfg)
	}
}
func TestDatabaseBadPool(t *testing.T) {
	t.Setenv("APP_ENV", "test")
	t.Setenv("DB_MAX_OPEN_CONNS", "2")
	t.Setenv("DB_MAX_IDLE_CONNS", "3")
	if _, err := Load(); err == nil {
		t.Fatal("bad pool configuration accepted")
	}
}
func TestProductionRequiresDatabase(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("ALLOWED_ORIGINS", "https://scanova.example")
	t.Setenv("DATABASE_URL", "")
	if _, err := Load(); err == nil {
		t.Fatal("missing production DSN accepted")
	}
}
