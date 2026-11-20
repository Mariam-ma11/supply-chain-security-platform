package router

import (
	"context"
	"github.com/gin-gonic/gin"
	"log/slog"
	"net/http"
	"scanova/backend/internal/api"
	"scanova/backend/internal/config"
	"scanova/backend/internal/middleware"
)

// New preserves the M1.1 router contract for existing callers and tests.
func New(cfg config.Config, logger *slog.Logger) *gin.Engine {
	return NewWithReadiness(cfg, logger, nil)
}

// NewWithReadiness exposes database readiness without affecting liveness.
func NewWithReadiness(cfg config.Config, logger *slog.Logger, dbCheck func(context.Context) error) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(middleware.RequestID(), middleware.Logging(logger), middleware.Recovery(logger), middleware.CORS(cfg.AllowedOrigins))
	r.NoRoute(api.NotFound)
	r.NoMethod(api.MethodNotAllowed)
	r.HandleMethodNotAllowed = true
	r.GET("/health", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"status": "ok", "service": "scanova-backend"}) })
	r.GET("/ready", func(c *gin.Context) {
		if dbCheck == nil || dbCheck(c.Request.Context()) != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"status": "not_ready", "database": "unavailable"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"status": "ready", "database": "ok"})
	})
	v1 := r.Group("/api/v1")
	v1.GET("/ping", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"message": "pong"}) })
	return r
}
