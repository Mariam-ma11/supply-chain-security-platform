// Package handlers exposes M1.3 REST APIs. All CRUD operations use the injected Repository.
// M1.3 has NO production authentication: these endpoints are dev/test-only until M1.6.
package handlers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"context"
	"github.com/gin-gonic/gin"
	"scanova/backend/internal/api"
	"scanova/backend/internal/orchestrator"
	"scanova/backend/internal/store"
	"scanova/backend/internal/validation"
	"scanova/backend/pkg/scannercontract"
)

type Scheduler interface {
	Schedule(context.Context, string, string) (int, error)
}

type Handler struct {
	Repo          store.Repository
	OwnerID       string
	Scheduler     Scheduler
	RealScheduler Scheduler
}

func New(repo store.Repository, ownerID string) *Handler { return NewWithScheduler(repo, ownerID, nil) }
func NewWithScheduler(repo store.Repository, ownerID string, scheduler Scheduler) *Handler {
	return &Handler{Repo: repo, OwnerID: ownerID, Scheduler: scheduler}
}
func NewWithScanners(repo store.Repository, ownerID string, mock, real Scheduler) *Handler {
	return &Handler{Repo: repo, OwnerID: ownerID, Scheduler: mock, RealScheduler: real}
}

func invalid(c *gin.Context, msg string) {
	api.Failure(c, http.StatusBadRequest, "INVALID_REQUEST", msg)
}
func (h *Handler) repoError(c *gin.Context, err error) {
	if errors.Is(err, store.ErrNotFound) {
		api.Failure(c, http.StatusNotFound, "NOT_FOUND", "Resource not found")
		return
	}
	// Never expose SQL, connection strings, or table names to clients.
	api.Failure(c, http.StatusInternalServerError, "DATABASE_ERROR", "An internal database operation failed")
}

// readJSON accepts one object only; rejecting unexpected keys avoids silently ignoring typos.
func readJSON(c *gin.Context, dst any, allowEmpty bool) error {
	ct := strings.ToLower(strings.TrimSpace(strings.Split(c.GetHeader("Content-Type"), ";")[0]))
	if ct != "application/json" && !(allowEmpty && c.Request.ContentLength == 0) {
		return fmt.Errorf("Content-Type must be application/json")
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64*1024)
	decoder := json.NewDecoder(c.Request.Body)
	var raw json.RawMessage
	if err := decoder.Decode(&raw); err != nil {
		if allowEmpty && errors.Is(err, io.EOF) {
			return nil
		}
		return fmt.Errorf("body must contain a valid JSON object under 64 KiB")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("body must contain exactly one JSON object")
	}
	// The JSON decoder accepts null into a non-pointer struct without error.
	// Require an object explicitly, even when an entirely empty body is allowed.
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return fmt.Errorf("body must contain a valid JSON object under 64 KiB")
	}
	objectDecoder := json.NewDecoder(bytes.NewReader(raw))
	objectDecoder.DisallowUnknownFields()
	if err := objectDecoder.Decode(dst); err != nil {
		return fmt.Errorf("body must contain a valid JSON object under 64 KiB")
	}
	return nil
}
func projectID(c *gin.Context) (string, bool) {
	id := c.Param("project_id")
	if !validation.UUID(id) {
		invalid(c, "project_id must be a UUID")
		return "", false
	}
	return id, true
}
func scanID(c *gin.Context) (string, bool) {
	id := c.Param("scan_id")
	if !validation.UUID(id) {
		invalid(c, "scan_id must be a UUID")
		return "", false
	}
	return id, true
}
func page(c *gin.Context) (int, int, bool) {
	limit, offset, err := validation.Pagination(c.Query("limit"), c.Query("offset"))
	if err != nil {
		invalid(c, err.Error())
		return 0, 0, false
	}
	return limit, offset, true
}

func (h *Handler) CreateProject(c *gin.Context) {
	var input struct {
		Name          string `json:"name"`
		RepositoryURL string `json:"repository_url"`
		DefaultBranch string `json:"default_branch"`
	}
	if err := readJSON(c, &input, false); err != nil {
		invalid(c, err.Error())
		return
	}
	if err := validation.ProjectName(input.Name); err != nil {
		invalid(c, err.Error())
		return
	}
	if err := validation.RepositoryURL(input.RepositoryURL); err != nil {
		invalid(c, err.Error())
		return
	}
	if input.DefaultBranch == "" {
		input.DefaultBranch = "main"
	}
	if err := validation.BranchName(input.DefaultBranch); err != nil {
		invalid(c, err.Error())
		return
	}
	result, err := h.Repo.CreateProject(c.Request.Context(), h.OwnerID, store.NewProject{Name: input.Name, RepositoryURL: input.RepositoryURL, DefaultBranch: input.DefaultBranch})
	if err != nil {
		h.repoError(c, err)
		return
	}
	c.Header("Location", "/api/v1/projects/"+result.ID)
	c.JSON(http.StatusCreated, gin.H{"project": result})
}
func (h *Handler) ListProjects(c *gin.Context) {
	limit, offset, ok := page(c)
	if !ok {
		return
	}
	items, total, err := h.Repo.ListProjects(c.Request.Context(), h.OwnerID, limit, offset)
	if err != nil {
		h.repoError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"projects": items, "total": total, "limit": limit, "offset": offset})
}
func (h *Handler) GetProject(c *gin.Context) {
	id, ok := projectID(c)
	if !ok {
		return
	}
	result, err := h.Repo.GetProject(c.Request.Context(), h.OwnerID, id)
	if err != nil {
		h.repoError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"project": result})
}
func (h *Handler) UpdateProject(c *gin.Context) {
	id, ok := projectID(c)
	if !ok {
		return
	}
	var input struct {
		Name          *string `json:"name"`
		RepositoryURL *string `json:"repository_url"`
		DefaultBranch *string `json:"default_branch"`
	}
	if err := readJSON(c, &input, false); err != nil {
		invalid(c, err.Error())
		return
	}
	if input.Name == nil && input.RepositoryURL == nil && input.DefaultBranch == nil {
		invalid(c, "at least one field is required")
		return
	}
	if input.Name != nil {
		if err := validation.ProjectName(*input.Name); err != nil {
			invalid(c, err.Error())
			return
		}
	}
	if input.RepositoryURL != nil {
		if err := validation.RepositoryURL(*input.RepositoryURL); err != nil {
			invalid(c, err.Error())
			return
		}
	}
	if input.DefaultBranch != nil {
		if err := validation.BranchName(*input.DefaultBranch); err != nil {
			invalid(c, err.Error())
			return
		}
	}
	result, err := h.Repo.UpdateProject(c.Request.Context(), h.OwnerID, id, store.ProjectPatch{Name: input.Name, RepositoryURL: input.RepositoryURL, DefaultBranch: input.DefaultBranch})
	if err != nil {
		h.repoError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"project": result})
}
func (h *Handler) CreateScan(c *gin.Context) {
	id, ok := projectID(c)
	if !ok {
		return
	}
	var input struct {
		CommitSHA *string `json:"commit_sha"`
	}
	if err := readJSON(c, &input, true); err != nil {
		invalid(c, err.Error())
		return
	}
	if input.CommitSHA != nil && !validation.CommitSHA(*input.CommitSHA) {
		invalid(c, "commit_sha must contain 7 to 64 hexadecimal characters")
		return
	}
	result, err := h.Repo.CreateScan(c.Request.Context(), h.OwnerID, id, input.CommitSHA)
	if err != nil {
		h.repoError(c, err)
		return
	}
	c.Header("Location", "/api/v1/scans/"+result.ID)
	// A record is created, but NO scanner is started until M1.4/M1.5.
	c.JSON(http.StatusAccepted, gin.H{"scan": result, "execution_state": "not_scheduled"})
}
func (h *Handler) GetScan(c *gin.Context) {
	id, ok := scanID(c)
	if !ok {
		return
	}
	result, err := h.Repo.GetScan(c.Request.Context(), h.OwnerID, id)
	if err != nil {
		h.repoError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"scan": result})
}
func (h *Handler) ListScanTasks(c *gin.Context) {
	id, ok := scanID(c)
	if !ok {
		return
	}
	items, err := h.Repo.ListScanTasks(c.Request.Context(), h.OwnerID, id)
	if err != nil {
		h.repoError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"scan_id": id, "tasks": items})
}
func (h *Handler) ListFindings(c *gin.Context) {
	id, ok := scanID(c)
	if !ok {
		return
	}
	limit, offset, ok := page(c)
	if !ok {
		return
	}
	severity := c.Query("severity")
	if severity != "" && !scannercontract.Severity(severity).Valid() {
		invalid(c, "invalid severity filter")
		return
	}
	scanner := c.Query("scanner_type")
	if scanner != "" && !scannercontract.ScannerType(scanner).Valid() {
		invalid(c, "invalid scanner_type filter")
		return
	}
	items, total, err := h.Repo.ListFindings(c.Request.Context(), h.OwnerID, id, store.FindingFilter{Severity: severity, ScannerType: scanner, Limit: limit, Offset: offset})
	if err != nil {
		h.repoError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"scan_id": id, "findings": items, "total": total, "limit": limit, "offset": offset})
}
func (h *Handler) ListSBOM(c *gin.Context) {
	id, ok := scanID(c)
	if !ok {
		return
	}
	docs, components, err := h.Repo.ListSBOM(c.Request.Context(), h.OwnerID, id)
	if err != nil {
		h.repoError(c, err)
		return
	}
	// Only metadata is available here. Downloading CycloneDX files is part of M1.5.
	c.JSON(http.StatusOK, gin.H{"scan_id": id, "documents": docs, "components": components})
}
func (h *Handler) GetRisk(c *gin.Context) {
	id, ok := scanID(c)
	if !ok {
		return
	}
	assessment, err := h.Repo.GetRisk(c.Request.Context(), h.OwnerID, id)
	if errors.Is(err, store.ErrNotFound) {
		// Lack of a risk result is not a score of zero.
		api.Failure(c, http.StatusNotFound, "RISK_NOT_AVAILABLE", "No stored risk assessment is available for this scan")
		return
	}
	if err != nil {
		h.repoError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"scan_id": id, "risk_assessment": assessment})
}

// ExecuteMockScan runs only in local development, with a prepared dev user.
// Real scanner execution and results persistence are explicitly NOT M1.4.
func (h *Handler) ExecuteMockScan(c *gin.Context) {
	id, ok := scanID(c)
	if !ok {
		return
	}
	if h.Scheduler == nil {
		api.Failure(c, http.StatusServiceUnavailable, "MOCK_DISABLED", "Mock executor is disabled")
		return
	}
	count, err := h.Scheduler.Schedule(c.Request.Context(), h.OwnerID, id)
	switch {
	case errors.Is(err, orchestrator.ErrNotFound):
		api.Failure(c, http.StatusNotFound, "NOT_FOUND", "Scan not found")
	case errors.Is(err, orchestrator.ErrAlreadyScheduled):
		api.Failure(c, http.StatusConflict, "SCAN_ALREADY_SCHEDULED", "Scan already started or finished")
	case errors.Is(err, orchestrator.ErrQueueFull), errors.Is(err, orchestrator.ErrNotStarted):
		api.Failure(c, http.StatusServiceUnavailable, "EXECUTOR_UNAVAILABLE", "Mock executor is unavailable; retry later")
	case err != nil:
		api.Failure(c, http.StatusInternalServerError, "ORCHESTRATOR_ERROR", "Could not queue mock scan")
	default:
		c.JSON(http.StatusAccepted, gin.H{
			"scan_id": id, "execution_state": "queued_mock", "task_count": count,
			"note": "Mock lifecycle only; no real security scan was performed",
		})
	}
}

// ExecuteRealScan is a local-only demo endpoint enabled explicitly by the
// operator. The scan target is fixed by DEPSCOPE_SCAN_WORKSPACE configuration.
func (h *Handler) ExecuteRealScan(c *gin.Context) {
	id, ok := scanID(c)
	if !ok {
		return
	}
	if h.RealScheduler == nil {
		api.Failure(c, http.StatusServiceUnavailable, "REAL_SCANNERS_DISABLED", "Real scanner integration is disabled")
		return
	}
	count, err := h.RealScheduler.Schedule(c.Request.Context(), h.OwnerID, id)
	switch {
	case errors.Is(err, orchestrator.ErrNotFound):
		api.Failure(c, http.StatusNotFound, "NOT_FOUND", "Scan not found")
	case errors.Is(err, orchestrator.ErrAlreadyScheduled):
		api.Failure(c, http.StatusConflict, "SCAN_ALREADY_SCHEDULED", "Scan already started or finished")
	case errors.Is(err, orchestrator.ErrQueueFull), errors.Is(err, orchestrator.ErrNotStarted):
		api.Failure(c, http.StatusServiceUnavailable, "EXECUTOR_UNAVAILABLE", "Scanner executor unavailable")
	case err != nil:
		api.Failure(c, http.StatusInternalServerError, "ORCHESTRATOR_ERROR", "Could not queue real scan")
	default:
		c.JSON(http.StatusAccepted, gin.H{"scan_id": id, "execution_state": "queued_real", "task_count": count,
			"note": "Scans only the preconfigured local workspace; individual tools may fail if missing"})
	}
}
