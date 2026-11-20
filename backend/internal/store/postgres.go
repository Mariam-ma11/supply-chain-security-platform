package store

import (
	"context"
	"errors"
	"gorm.io/gorm"
	"scanova/backend/internal/models"
	"time"
)

type Postgres struct{ db *gorm.DB }

func NewPostgres(db *gorm.DB) *Postgres { return &Postgres{db: db} }

func notFound(err error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ErrNotFound
	}
	return err
}

func (s *Postgres) CreateProject(ctx context.Context, owner string, input NewProject) (models.Project, error) {
	p := models.Project{OwnerID: owner, Name: input.Name, RepositoryURL: input.RepositoryURL, DefaultBranch: input.DefaultBranch}
	if err := s.db.WithContext(ctx).Create(&p).Error; err != nil {
		return models.Project{}, err
	}
	return p, nil
}
func (s *Postgres) ListProjects(ctx context.Context, owner string, limit, offset int) ([]models.Project, int64, error) {
	q := s.db.WithContext(ctx).Model(&models.Project{}).Where("owner_id = ?", owner)
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	results := make([]models.Project, 0)
	if err := q.Order("created_at DESC, id DESC").Limit(limit).Offset(offset).Find(&results).Error; err != nil {
		return nil, 0, err
	}
	return results, total, nil
}
func (s *Postgres) GetProject(ctx context.Context, owner, id string) (models.Project, error) {
	var p models.Project
	err := s.db.WithContext(ctx).Where("id = ? AND owner_id = ?", id, owner).First(&p).Error
	return p, notFound(err)
}
func (s *Postgres) UpdateProject(ctx context.Context, owner, id string, patch ProjectPatch) (models.Project, error) {
	changes := map[string]any{"updated_at": time.Now().UTC()}
	if patch.Name != nil {
		changes["name"] = *patch.Name
	}
	if patch.RepositoryURL != nil {
		changes["repository_url"] = *patch.RepositoryURL
	}
	if patch.DefaultBranch != nil {
		changes["default_branch"] = *patch.DefaultBranch
	}
	var result models.Project
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var p models.Project
		if err := tx.Where("id = ? AND owner_id = ?", id, owner).First(&p).Error; err != nil {
			return notFound(err)
		}
		q := tx.Model(&models.Project{}).Where("id = ? AND owner_id = ?", id, owner).Updates(changes)
		if q.Error != nil {
			return q.Error
		}
		if q.RowsAffected == 0 {
			return ErrNotFound
		}
		return tx.Where("id = ? AND owner_id = ?", id, owner).First(&result).Error
	})
	return result, notFound(err)
}
func (s *Postgres) CreateScan(ctx context.Context, owner, projectID string, commitSHA *string) (models.Scan, error) {
	var scan models.Scan
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var project models.Project
		if err := tx.Select("id").Where("id = ? AND owner_id = ?", projectID, owner).First(&project).Error; err != nil {
			return notFound(err)
		}
		scan = models.Scan{ProjectID: projectID, CommitSHA: commitSHA, Status: "pending"}
		return tx.Create(&scan).Error
	})
	return scan, err
}
func (s *Postgres) scopedScan(ctx context.Context, owner, scanID string) (models.Scan, error) {
	var scan models.Scan
	err := s.db.WithContext(ctx).Model(&models.Scan{}).
		Select("scans.*").Joins("JOIN projects ON projects.id = scans.project_id").
		Where("scans.id = ? AND projects.owner_id = ?", scanID, owner).First(&scan).Error
	return scan, notFound(err)
}
func (s *Postgres) GetScan(ctx context.Context, owner, scanID string) (models.Scan, error) {
	return s.scopedScan(ctx, owner, scanID)
}
func (s *Postgres) ListScanTasks(ctx context.Context, owner, scanID string) ([]models.ScanTask, error) {
	if _, err := s.scopedScan(ctx, owner, scanID); err != nil {
		return nil, err
	}
	items := make([]models.ScanTask, 0)
	err := s.db.WithContext(ctx).Where("scan_id = ?", scanID).Order("created_at ASC, id ASC").Find(&items).Error
	return items, err
}
func (s *Postgres) ListFindings(ctx context.Context, owner, scanID string, filter FindingFilter) ([]models.Finding, int64, error) {
	if _, err := s.scopedScan(ctx, owner, scanID); err != nil {
		return nil, 0, err
	}
	q := s.db.WithContext(ctx).Model(&models.Finding{}).Where("scan_id = ?", scanID)
	if filter.Severity != "" {
		q = q.Where("severity = ?", filter.Severity)
	}
	if filter.ScannerType != "" {
		q = q.Where("scanner_type = ?", filter.ScannerType)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	items := make([]models.Finding, 0)
	err := q.Order("created_at DESC, id DESC").Limit(filter.Limit).Offset(filter.Offset).Find(&items).Error
	return items, total, err
}
func (s *Postgres) ListSBOM(ctx context.Context, owner, scanID string) ([]models.SBOMDocument, []models.Component, error) {
	if _, err := s.scopedScan(ctx, owner, scanID); err != nil {
		return nil, nil, err
	}
	docs := make([]models.SBOMDocument, 0)
	if err := s.db.WithContext(ctx).Where("scan_id = ?", scanID).Order("created_at DESC").Find(&docs).Error; err != nil {
		return nil, nil, err
	}
	components := make([]models.Component, 0)
	if err := s.db.WithContext(ctx).Where("scan_id = ?", scanID).Order("name ASC, version ASC").Find(&components).Error; err != nil {
		return nil, nil, err
	}
	return docs, components, nil
}
func (s *Postgres) GetRisk(ctx context.Context, owner, scanID string) (models.RiskAssessment, error) {
	if _, err := s.scopedScan(ctx, owner, scanID); err != nil {
		return models.RiskAssessment{}, err
	}
	var risk models.RiskAssessment
	err := s.db.WithContext(ctx).Where("scan_id = ?", scanID).First(&risk).Error
	return risk, notFound(err)
}
