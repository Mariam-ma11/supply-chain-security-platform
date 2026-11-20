package config

import "testing"

func TestM24ConfigRequiresRealScan(t *testing.T) {
	t.Setenv("DEPSCOPE_M2_INTEGRATION_ENABLED", "true")
	t.Setenv("DEPSCOPE_REAL_SCAN_ENABLED", "false")
	t.Setenv("APP_ENV", "development")
	if _, err := Load(); err == nil {
		t.Fatal("M2 integration without real scan accepted")
	}
}
func TestM24RejectsBadMetadataMode(t *testing.T) {
	t.Setenv("DEPSCOPE_M2_METADATA_MODE", "whatever")
	t.Setenv("DEPSCOPE_M2_INTEGRATION_ENABLED", "false")
	if _, err := Load(); err == nil {
		t.Fatal("bad metadata mode accepted")
	}
}
