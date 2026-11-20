package middleware

import (
	"github.com/gin-gonic/gin"
	"log/slog"
	"time"
)

func Logging(logger *slog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()
		id, _ := c.Get("request_id")
		logger.Info("http_request", "method", c.Request.Method, "route", c.FullPath(), "status", c.Writer.Status(), "duration_ms", time.Since(start).Milliseconds(), "request_id", id)
	}
}
