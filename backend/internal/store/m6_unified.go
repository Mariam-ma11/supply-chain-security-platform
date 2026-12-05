package store

import (
	"context"
	"fmt"
	"gorm.io/gorm"
	"scanova/backend/internal/m6review"
)

// UnifiedRisk returns the two independent risk dimensions without averaging
// heuristic scores and vulnerability severity into a misleading new number.
func (s *Postgres) UnifiedRisk(ctx context.Context, ownerID, scanID string) (map[string]interface{}, error) {
	var out map[string]interface{}
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var scan struct{ Status string }
		q := tx.Table("scans").Select("scans.status").Joins("JOIN projects ON projects.id = scans.project_id").Where("scans.id = ? AND projects.owner_id = ?", scanID, ownerID).Scan(&scan)
		if q.Error != nil {
			return q.Error
		}
		if q.RowsAffected != 1 {
			return ErrNotFound
		}
		var rows []struct {
			AssessmentID string
			Score        *int
			PriorityRank int
		}
		if err := tx.Table("scan_package_risks").Select("assessment_id, score, priority_rank").Where("scan_id = ?", scanID).Limit(10001).Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) > 10000 {
			return fmt.Errorf("M6 review limit")
		}
		rs := make([]m6review.PackageRisk, 0, len(rows))
		for _, r := range rows {
			rs = append(rs, m6review.PackageRisk{ID: r.AssessmentID, Score: r.Score, Rank: r.PriorityRank})
		}
		cov, err := m6review.Summarize(rs)
		if err != nil {
			return err
		}
		var comps []m6review.Component
		if err := tx.Table("components").Select("name,version,COALESCE(purl,'') AS purl").Where("scan_id = ?", scanID).Limit(10001).Scan(&comps).Error; err != nil {
			return err
		}
		if len(comps) > 10000 {
			return fmt.Errorf("M6 inventory limit")
		}
		eligible, excluded := m6review.Inventory(comps)
		var counts []struct {
			ScannerType string
			Severity    string
			Count       int
		}
		if err := tx.Table("findings").Select("scanner_type, lower(severity::text) AS severity, count(*) AS count").Where("scan_id = ?", scanID).Group("scanner_type, lower(severity::text)").Scan(&counts).Error; err != nil {
			return err
		}
		byScanner := map[string]int{}
		bySeverity := map[string]int{}
		for _, r := range counts {
			byScanner[r.ScannerType] += r.Count
			bySeverity[r.Severity] += r.Count
		}
		var risk struct {
			RiskScore *float64
			RiskLevel string
		}
		q = tx.Table("risk_assessments").Select("risk_score,risk_level").Where("scan_id = ?", scanID).Limit(1).Scan(&risk)
		if q.Error != nil {
			return q.Error
		}
		var existing interface{}
		if q.RowsAffected == 1 {
			existing = map[string]interface{}{"score": risk.RiskScore, "level": risk.RiskLevel}
		}
		status := "not_available"
		if len(rows) > 0 {
			status = "partial"
			if len(rows) == len(eligible) {
				status = "inventory_reviewed"
			}
		}
		out = map[string]interface{}{"scan_id": scanID, "scan_status": scan.Status, "scanner_risk": existing, "scanner_counts": byScanner, "severity_counts": bySeverity, "package_review": cov, "package_review_status": status, "eligible_packages": len(eligible), "excluded_component_rows": excluded, "policy": "separate-dimensions-v1", "metadata_coverage": "not_verified"}
		return nil
	})
	return out, err
}
