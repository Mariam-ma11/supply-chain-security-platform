package config

import "testing"

func TestOrchestratorConfigDefaults(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("HTTP_PORT", "8080")
	t.Setenv("ORCH_WORKERS", "4")
	t.Setenv("MOCK_TASK_TIMEOUT", "4s")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OrchWorkers != 4 || cfg.MockTaskTimeout.Seconds() != 4 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}
func TestOrchestratorRejectsInvalidWorkerCount(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("ORCH_WORKERS", "32")
	if _, err := Load(); err == nil {
		t.Fatal("expected invalid worker count")
	}
}
