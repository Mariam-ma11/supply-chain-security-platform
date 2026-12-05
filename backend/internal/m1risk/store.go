package m1risk

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"scanova/backend/internal/models"
)

var (
	ErrNotReal     = errors.New("only real scans can be assessed")
	ErrNotTerminal = errors.New("scan is not yet finished")
)

// Upsert runs inside the calling transaction and never overwrites an existing
// risk assessment. If M6 already stored a final assessment, it takes priority.
// This function never reads secret evidence, URLs or full finding bodies.
func Upsert(tx *gorm.DB, scanID string) error {
	if tx == nil || scanID == "" {
		return fmt.Errorf("invalid risk assessment request")
	}
	var scan models.Scan
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
		Select("id", "status", "execution_mode").Where("id = ?", scanID).
		First(&scan).Error; err != nil {
		return err
	}
	if scan.ExecutionMode != "real" {
		return ErrNotReal
	}
	if scan.Status != "completed" && scan.Status != "partial" && scan.Status != "failed" {
		return ErrNotTerminal
	}
	var old int64
	if err := tx.Model(&models.RiskAssessment{}).Where("scan_id = ?", scanID).Count(&old).Error; err != nil {
		return err
	}
	if old > 0 {
		return nil
	}
	var findingRows []struct {
		Severity    string
		ScannerType string
	}
	if err := tx.Model(&models.Finding{}).Select("severity", "scanner_type").Where("scan_id = ?", scanID).Find(&findingRows).Error; err != nil {
		return err
	}
	var taskRows []struct {
		Status      string
		ScannerType string
	}
	if err := tx.Model(&models.ScanTask{}).Select("status", "scanner_type").Where("scan_id = ?", scanID).Find(&taskRows).Error; err != nil {
		return err
	}
	findings := make([]Finding, 0, len(findingRows))
	for _, r := range findingRows {
		findings = append(findings, Finding{Severity: strings.TrimSpace(r.Severity), ScannerType: r.ScannerType})
	}
	tasks := make([]CoverageTask, 0, len(taskRows))
	for _, r := range taskRows {
		tasks = append(tasks, CoverageTask{Status: r.Status, ScannerType: r.ScannerType})
	}
	now := time.Now().UTC()
	a, err := Build(findings, tasks, scan.Status, now)
	if err != nil {
		return err
	}
	assessment := models.RiskAssessment{ScanID: scanID, RiskScore: a.Score, RiskLevel: a.Level, Summary: a.Summary, EvaluatedAt: &now}
	return tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "scan_id"}}, DoNothing: true}).Create(&assessment).Error
}
