package handlers

import (
	"context"
	"net/http"
	"scanova/backend/internal/api"
	"scanova/backend/internal/maliciouspackage"

	"github.com/gin-gonic/gin"
)

// ListPackageRisks serves saved, owner-authorized M6 heuristic assessments.
// Existing router middleware performs token authentication separately.
func (h *Handler) ListPackageRisks(c *gin.Context) {
	id, ok := scanID(c)
	if !ok {
		return
	}
	limit, offset, ok := page(c)
	if !ok {
		return
	}
	repo, ok := h.Repo.(interface {
		ListPackageRisks(context.Context, string, string, int, int) ([]maliciouspackage.RiskAPIItem, int64, error)
	})
	if !ok {
		api.Failure(c, http.StatusInternalServerError, "RISK_STORE_UNAVAILABLE", "Risk service unavailable")
		return
	}
	items, total, err := repo.ListPackageRisks(c.Request.Context(), h.OwnerID, id, limit, offset)
	if err != nil {
		h.repoError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"scan_id": id, "risks": items, "total": total, "limit": limit, "offset": offset})
}
