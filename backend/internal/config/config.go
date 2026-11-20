package config

import (
	"fmt"
	"net"
	"os"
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
