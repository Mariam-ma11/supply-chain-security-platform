package store

import (
	"context"
	"errors"
	"scanova/backend/internal/models"
)

var ErrNotFound = errors.New("resource not found")

type NewProject struct{ Name, RepositoryURL, DefaultBranch string }
type ProjectPatch struct{ Name, RepositoryURL, DefaultBranch *string }
type FindingFilter struct {
	Severity, ScannerType string
	Limit, Offset         int
}

type Repository interface {
	CreateProject(context.Context, string, NewProject) (models.Project, error)
	ListProjects(context.Context, string, int, int) ([]models.Project, int64, error)
	GetProject(context.Context, string, string) (models.Project, error)
	UpdateProject(context.Context, string, string, ProjectPatch) (models.Project, error)
	CreateScan(context.Context, string, string, *string) (models.Scan, error)
	GetScan(context.Context, string, string) (models.Scan, error)
	ListScanTasks(context.Context, string, string) ([]models.ScanTask, error)
	ListFindings(context.Context, string, string, FindingFilter) ([]models.Finding, int64, error)
	ListSBOM(context.Context, string, string) ([]models.SBOMDocument, []models.Component, error)
	GetRisk(context.Context, string, string) (models.RiskAssessment, error)
}
