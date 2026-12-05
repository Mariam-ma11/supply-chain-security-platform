package router

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
	"scanova/backend/internal/api"
	"scanova/backend/internal/config"
	"scanova/backend/internal/handlers"
	"scanova/backend/internal/middleware"
	"scanova/backend/internal/orchestrator"
	"scanova/backend/internal/store"
	"scanova/backend/internal/validation"
)

// New preserves the M1.1 API for existing callers/tests.
func New(cfg config.Config, logger *slog.Logger) *gin.Engine {
	return NewWithReadiness(cfg, logger, nil)
}

// NewWithReadiness preserves M1.2 health/readiness behavior.
func NewWithReadiness(cfg config.Config, logger *slog.Logger, dbCheck func(context.Context) error) *gin.Engine {
	return NewWithRepository(cfg, logger, dbCheck, nil)
}

// NewWithRepository registers M1.3 CRUD only in local dev/test mode with an
// explicitly configured user. M1.6 adds a local demo bearer guard, not production auth.
func NewWithRepository(cfg config.Config, logger *slog.Logger, dbCheck func(context.Context) error, repo store.Repository) *gin.Engine {
	return NewWithOrchestrator(cfg, logger, dbCheck, repo, nil)
}

// NewWithOrchestrator only exposes mock execution in local dev/test.
func NewWithOrchestrator(cfg config.Config, logger *slog.Logger, dbCheck func(context.Context) error, repo store.Repository, engine *orchestrator.Engine) *gin.Engine {
	return NewWithScanners(cfg, logger, dbCheck, repo, engine, nil)
}

// NewWithScanners preserves mock operation while optionally registering
// the separate, loopback-only real execution endpoint.
func NewWithScanners(cfg config.Config, logger *slog.Logger, dbCheck func(context.Context) error, repo store.Repository, mock, real *orchestrator.Engine) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(middleware.RequestID(), middleware.Logging(logger), middleware.Recovery(logger), middleware.CORS(cfg.AllowedOrigins), middleware.SecurityHeaders())
	r.NoRoute(api.NotFound)
	r.NoMethod(api.MethodNotAllowed)
	r.HandleMethodNotAllowed = true
	r.GET("/health", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"status": "ok", "service": "depscope-backend"}) })
	r.GET("/ready", func(c *gin.Context) {
		if dbCheck == nil || dbCheck(c.Request.Context()) != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"status": "not_ready", "database": "unavailable"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"status": "ready", "database": "ok"})
	})
	v1 := r.Group("/api/v1")
	v1.GET("/ping", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"message": "pong"}) })
	if repo != nil && (cfg.Environment == "development" || cfg.Environment == "test") && validation.UUID(cfg.DevUserID) {
		h := handlers.NewWithScanners(repo, cfg.DevUserID, mock, real)
		protected := v1.Group("")
		protected.Use(middleware.RateLimit(cfg.RateLimitPerMinute))
		if cfg.DemoAPIToken != "" {
			protected.Use(middleware.DemoBearer(cfg.DemoAPIToken))
		}
		protected.POST("/projects", h.CreateProject)
		protected.GET("/projects", h.ListProjects)
		protected.GET("/projects/:project_id", h.GetProject)
		protected.PATCH("/projects/:project_id", h.UpdateProject)
		protected.POST("/projects/:project_id/scans", h.CreateScan)
		protected.GET("/scans/:scan_id", h.GetScan)
		if mock != nil {
			protected.POST("/scans/:scan_id/execute-mock", h.ExecuteMockScan)
		}
		if real != nil {
			protected.POST("/scans/:scan_id/execute-real", h.ExecuteRealScan)
		}
		protected.GET("/scans/:scan_id/tasks", h.ListScanTasks)
		protected.GET("/scans/:scan_id/findings", h.ListFindings)
		protected.GET("/scans/:scan_id/package-risks", h.ListPackageRisks)
		protected.GET("/scans/:scan_id/unified-risk", h.UnifiedRisk)
		protected.GET("/scans/:scan_id/dependency-analysis", h.GetDependencyAnalysis)
		protected.GET("/scans/:scan_id/sbom", h.ListSBOM)
		protected.GET("/scans/:scan_id/risk-summary", h.GetRisk)
	}
	return r
}
