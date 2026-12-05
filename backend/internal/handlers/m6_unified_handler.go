package handlers

import (
	"context"
	"github.com/gin-gonic/gin"
	"net/http"
	"scanova/backend/internal/api"
)

func (h *Handler) UnifiedRisk(c *gin.Context) {
	id, ok := scanID(c)
	if !ok {
		return
	}
	repo, ok := h.Repo.(interface {
		UnifiedRisk(context.Context, string, string) (map[string]interface{}, error)
	})
	if !ok {
		api.Failure(c, http.StatusInternalServerError, "RISK_STORE_UNAVAILABLE", "Risk service unavailable")
		return
	}
	data, err := repo.UnifiedRisk(c.Request.Context(), h.OwnerID, id)
	if err != nil {
		h.repoError(c, err)
		return
	}
	c.JSON(http.StatusOK, data)
}
