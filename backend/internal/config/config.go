package config

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"scanova/backend/internal/validation"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Environment       string
	Port              string
	LogLevel          string
	AllowedOrigins    []string
	ReadTimeout       time.Duration
	ReadHeaderTimeout time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	ShutdownTimeout   time.Duration
	DatabaseURL       string
	// DevUserID enables local-only M1.3 demo APIs, never production authentication.
	DevUserID string
	// DemoAPIToken guards local demo CRUD endpoints; never production auth.
	DemoAPIToken         string
	RateLimitPerMinute   int
	DBMaxOpenConns       int
	DBMaxIdleConns       int
	DBConnMaxLifetime    time.Duration
	DBConnectTimeout     time.Duration
	OrchWorkers          int
	MockTaskTimeout      time.Duration
	RealScanEnabled      bool
	RealTaskTimeout      time.Duration
	RealWorkspace        string
	ArtifactsDir         string
	ContainerImage       string
	M2IntegrationEnabled bool
	M2MetadataMode       string
}

func Load() (Config, error) {
	cfg := Config{Environment: env("APP_ENV", "development"), Port: env("HTTP_PORT", "8080"), LogLevel: env("LOG_LEVEL", "info")}
	n, err := strconv.Atoi(cfg.Port)
	if err != nil || n < 1 || n > 65535 {
		return cfg, fmt.Errorf("HTTP_PORT must be between 1 and 65535")
	}
	for _, allowed := range []string{"development", "test", "production"} {
		if cfg.Environment == allowed {
			goto validEnv
		}
	}
	return cfg, fmt.Errorf("APP_ENV must be development, test or production")
validEnv:
	switch cfg.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return cfg, fmt.Errorf("LOG_LEVEL is invalid")
	}
	originVal := strings.TrimSpace(os.Getenv("ALLOWED_ORIGINS"))
	if originVal == "" && cfg.Environment != "production" {
		originVal = "http://localhost:5173"
	}
	if originVal == "" {
		return cfg, fmt.Errorf("ALLOWED_ORIGINS is required in production")
	}
	seen := make(map[string]bool)
	for _, origin := range strings.Split(originVal, ",") {
		origin = strings.TrimSpace(origin)
		if origin == "*" {
			return cfg, fmt.Errorf("wildcard CORS origins are not allowed")
		}
		if origin == "" {
			return cfg, fmt.Errorf("ALLOWED_ORIGINS contains an empty origin")
		}
		if strings.HasSuffix(origin, "/") {
			return cfg, fmt.Errorf("CORS origin must not have a trailing slash")
		}
		if !validOrigin(origin) {
			return cfg, fmt.Errorf("invalid allowed origin %q", origin)
		}
		if !seen[origin] {
			cfg.AllowedOrigins = append(cfg.AllowedOrigins, origin)
			seen[origin] = true
		}
	}
	parseDuration := func(key string, def string) (time.Duration, error) {
		d, e := time.ParseDuration(env(key, def))
		if e != nil || d <= 0 {
			return 0, fmt.Errorf("%s must be a positive duration (e.g. 10s)", key)
		}
		return d, nil
	}
	if cfg.ReadTimeout, err = parseDuration("HTTP_READ_TIMEOUT", "10s"); err != nil {
		return cfg, err
	}
	if cfg.ReadHeaderTimeout, err = parseDuration("HTTP_READ_HEADER_TIMEOUT", "5s"); err != nil {
		return cfg, err
	}
	if cfg.WriteTimeout, err = parseDuration("HTTP_WRITE_TIMEOUT", "30s"); err != nil {
		return cfg, err
	}
	if cfg.IdleTimeout, err = parseDuration("HTTP_IDLE_TIMEOUT", "60s"); err != nil {
		return cfg, err
	}
	if cfg.ShutdownTimeout, err = parseDuration("HTTP_SHUTDOWN_TIMEOUT", "10s"); err != nil {
		return cfg, err
	}
	// DB config is optional in development/test to preserve M1.1 standalone APIs.
	// It is required when running the production service.
	cfg.DatabaseURL = strings.TrimSpace(os.Getenv("DATABASE_URL"))
	cfg.DevUserID = strings.TrimSpace(os.Getenv("DEPSCOPE_DEV_USER_ID"))
	cfg.DemoAPIToken = os.Getenv("DEPSCOPE_DEMO_API_TOKEN")
	if cfg.DemoAPIToken != "" {
		if cfg.Environment == "production" {
			return cfg, fmt.Errorf("DEPSCOPE_DEMO_API_TOKEN is local-only and forbidden in production")
		}
		if len(cfg.DemoAPIToken) < 32 || len(cfg.DemoAPIToken) > 4096 {
			return cfg, fmt.Errorf("DEPSCOPE_DEMO_API_TOKEN must be 32 to 4096 bytes")
		}
	}
	if cfg.DevUserID != "" && !validation.UUID(cfg.DevUserID) {
		return cfg, fmt.Errorf("DEPSCOPE_DEV_USER_ID must be a UUID")
	}
	if cfg.Environment == "production" && cfg.DevUserID != "" {
		return cfg, fmt.Errorf("DEPSCOPE_DEV_USER_ID cannot be used in production")
	}
	if cfg.Environment == "production" && cfg.DatabaseURL == "" {
		return cfg, fmt.Errorf("DATABASE_URL is required in production")
	}
	positiveInt := func(key string, fallback int) (int, error) {
		value := env(key, strconv.Itoa(fallback))
		n, e := strconv.Atoi(value)
		if e != nil || n < 1 || n > 500 {
			return 0, fmt.Errorf("%s must be between 1 and 500", key)
		}
		return n, nil
	}
	if cfg.DBMaxOpenConns, err = positiveInt("DB_MAX_OPEN_CONNS", 15); err != nil {
		return cfg, err
	}
	if cfg.DBMaxIdleConns, err = positiveInt("DB_MAX_IDLE_CONNS", 5); err != nil {
		return cfg, err
	}
	if cfg.DBMaxIdleConns > cfg.DBMaxOpenConns {
		return cfg, fmt.Errorf("DB_MAX_IDLE_CONNS cannot exceed DB_MAX_OPEN_CONNS")
	}
	if cfg.DBConnMaxLifetime, err = parseDuration("DB_CONN_MAX_LIFETIME", "30m"); err != nil {
		return cfg, err
	}
	if cfg.DBConnectTimeout, err = parseDuration("DB_CONNECT_TIMEOUT", "5s"); err != nil {
		return cfg, err
	}
	if cfg.RateLimitPerMinute, err = positiveInt("DEPSCOPE_RATE_LIMIT_PER_MINUTE", 120); err != nil {
		return cfg, err
	}
	if cfg.OrchWorkers, err = positiveInt("ORCH_WORKERS", 4); err != nil {
		return cfg, err
	}
	if cfg.OrchWorkers > 16 {
		return cfg, fmt.Errorf("ORCH_WORKERS must be between 1 and 16")
	}
	if cfg.MockTaskTimeout, err = parseDuration("MOCK_TASK_TIMEOUT", "4s"); err != nil {
		return cfg, err
	}
	rawEnabled := env("DEPSCOPE_REAL_SCAN_ENABLED", "false")
	if rawEnabled != "true" && rawEnabled != "false" {
		return cfg, fmt.Errorf("DEPSCOPE_REAL_SCAN_ENABLED must be true or false")
	}
	cfg.RealScanEnabled = rawEnabled == "true"
	if cfg.RealTaskTimeout, err = parseDuration("REAL_TASK_TIMEOUT", "180s"); err != nil {
		return cfg, err
	}
	cfg.RealWorkspace = strings.TrimSpace(os.Getenv("DEPSCOPE_SCAN_WORKSPACE"))
	cfg.ArtifactsDir = strings.TrimSpace(os.Getenv("DEPSCOPE_ARTIFACT_DIR"))
	cfg.ContainerImage = strings.TrimSpace(os.Getenv("DEPSCOPE_CONTAINER_IMAGE"))
	m2Enabled := env("DEPSCOPE_M2_INTEGRATION_ENABLED", "false")
	if m2Enabled != "true" && m2Enabled != "false" {
		return cfg, fmt.Errorf("DEPSCOPE_M2_INTEGRATION_ENABLED must be true or false")
	}
	cfg.M2IntegrationEnabled = m2Enabled == "true"
	cfg.M2MetadataMode = env("DEPSCOPE_M2_METADATA_MODE", "offline")
	if cfg.M2MetadataMode != "offline" && cfg.M2MetadataMode != "online" {
		return cfg, fmt.Errorf("DEPSCOPE_M2_METADATA_MODE must be offline or online")
	}
	if cfg.M2IntegrationEnabled && !cfg.RealScanEnabled {
		return cfg, fmt.Errorf("M2 integration requires real scan enabled")
	}

	if cfg.RealScanEnabled {
		if cfg.DemoAPIToken == "" {
			return cfg, fmt.Errorf("real scan demo requires DEPSCOPE_DEMO_API_TOKEN")
		}
		if cfg.Environment == "production" || cfg.DevUserID == "" {
			return cfg, fmt.Errorf("real scanner demo requires local dev user; production disabled")
		}
		if !filepath.IsAbs(cfg.RealWorkspace) || !filepath.IsAbs(cfg.ArtifactsDir) || cfg.RealWorkspace == "/" {
			return cfg, fmt.Errorf("scanner workspace and artifacts root must be absolute paths")
		}
		absWork, _ := filepath.Abs(cfg.RealWorkspace)
		absOutput, _ := filepath.Abs(cfg.ArtifactsDir)
		rel, _ := filepath.Rel(absWork, absOutput)
		if rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..") {
			return cfg, fmt.Errorf("artifact root cannot be inside scan workspace")
		}
		if cfg.RealTaskTimeout > 15*time.Minute {
			return cfg, fmt.Errorf("REAL_TASK_TIMEOUT must be at most 15m")
		}
	}
	return cfg, nil
}
func env(k, fallback string) string {
	if v, ok := os.LookupEnv(k); ok {
		return strings.TrimSpace(v)
	}
	return fallback
}
func validOrigin(s string) bool {
	// HTTP(S) scheme and explicit host only, with no user info, path, query or fragment.
	u, err := parseOrigin(s)
	return err == nil && u
}
func parseOrigin(s string) (bool, error) {
	parts := strings.SplitN(s, "://", 2)
	if len(parts) != 2 || (parts[0] != "http" && parts[0] != "https") {
		return false, fmt.Errorf("invalid scheme")
	}
	host := parts[1]
	if host == "" || strings.ContainsAny(host, `/?#@\ `) {
		return false, fmt.Errorf("invalid host")
	}
	if strings.HasPrefix(host, "[") {
		if _, _, err := net.SplitHostPort(host); err == nil {
			return true, nil
		}
		return strings.HasSuffix(host, "]"), nil
	}
	if strings.Count(host, ":") > 1 {
		return false, fmt.Errorf("invalid host")
	}
	if strings.Contains(host, ":") {
		_, port, ok := strings.Cut(host, ":")
		n, err := strconv.Atoi(port)
		if !ok || err != nil || n < 1 || n > 65535 {
			return false, fmt.Errorf("invalid port")
		}
	}
	return true, nil
}
