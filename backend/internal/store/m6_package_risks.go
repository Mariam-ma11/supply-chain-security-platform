package store

import (
	"context"
	"errors"
	"fmt"
	"scanova/backend/internal/maliciouspackage"
)

// ListPackageRisks owner-checks the scan *before* reading M6 assessments.
func (s *Postgres) ListPackageRisks(ctx context.Context, ownerID, scanID string, limit, offset int) ([]maliciouspackage.RiskAPIItem, int64, error) {
	if limit < 1 || limit > 100 || offset < 0 {
		return nil, 0, fmt.Errorf("invalid pagination")
	}
	var scans int64
	if err := s.db.WithContext(ctx).Table("scans").Joins("JOIN projects ON projects.id = scans.project_id").Where("scans.id = ? AND projects.owner_id = ?", scanID, ownerID).Count(&scans).Error; err != nil {
		return nil, 0, err
	}
	if scans != 1 {
		return nil, 0, ErrNotFound
	}
	q := s.db.WithContext(ctx).Model(&maliciouspackage.StoredRisk{}).Where("scan_id = ?", scanID)
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var rows []maliciouspackage.StoredRisk
	if err := q.Order("priority_rank ASC, assessment_id ASC").Limit(limit).Offset(offset).Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	items := make([]maliciouspackage.RiskAPIItem, 0, len(rows))
	for _, r := range rows {
		item, err := r.APIItem()
		if err != nil {
			return nil, 0, errors.New("invalid stored M6 risk assessment")
		}
		items = append(items, item)
	}
	return items, total, nil
}
