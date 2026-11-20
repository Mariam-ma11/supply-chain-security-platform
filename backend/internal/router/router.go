package router

import (
	"github.com/gin-gonic/gin"
	"log/slog"
	"net/http"
	"scanova/backend/internal/api"
	"scanova/backend/internal/config"
	"scanova/backend/internal/middleware"
)

func New(cfg config.Config, logger *slog.Logger) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(middleware.RequestID(), middleware.Logging(logger), middleware.Recovery(logger), middleware.CORS(cfg.AllowedOrigins))
	r.NoRoute(api.NotFound)
	r.NoMethod(api.MethodNotAllowed)
	r.HandleMethodNotAllowed = true
	r.GET("/health", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"status": "ok", "service": "scanova-backend"}) })
	v1 := r.Group("/api/v1")
	v1.GET("/ping", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"message": "pong"}) })
	return r
}
