package middleware

import (
	"github.com/gin-gonic/gin"
	"log/slog"
	"net/http"
	"scanova/backend/internal/api"
)

func Recovery(logger *slog.Logger) gin.HandlerFunc {
	return gin.CustomRecovery(func(c *gin.Context, recovered any) {
		// Never reveal the panic or stack trace in the HTTP response.
		logger.Error("request_panic", "recovered", recovered)
		api.Failure(c, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal server error")
	})
}
