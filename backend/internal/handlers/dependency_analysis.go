package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/gin-gonic/gin"
	"net/http"
	"scanova/backend/internal/api"
	"scanova/backend/internal/store"
)

type dependencyReportReader interface {
	GetDependencyAnalysis(context.Context, string, string) (json.RawMessage, error)
}

// GET /api/v1/scans/:scan_id/dependency-analysis exposes the full normalized
// M2.3 metadata. Route protection is inherited from the existing demo bearer.
func (h *Handler) GetDependencyAnalysis(c *gin.Context) {
	id, ok := scanID(c)
	if !ok {
		return
	}
	reader, ok := h.Repo.(dependencyReportReader)
	if !ok {
		api.Failure(c, http.StatusServiceUnavailable, "ANALYSIS_UNAVAILABLE", "Dependency analysis storage is unavailable")
		return
	}
	report, err := reader.GetDependencyAnalysis(c.Request.Context(), h.OwnerID, id)
	if errors.Is(err, store.ErrNotFound) {
		api.Failure(c, http.StatusNotFound, "ANALYSIS_NOT_AVAILABLE", "No processed dependency analysis for this scan")
		return
	}
	if err != nil {
		h.repoError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"scan_id": id, "analysis": report})
}
