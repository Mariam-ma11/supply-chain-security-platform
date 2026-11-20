package maliciouspackage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"gorm.io/gorm"
)

var (
	ErrScanNotFound = errors.New("scan not found for owner")
	ErrNoComponents = errors.New("no stored dependency inventory for scan")
)
var m6UUID = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// StoredRisk stores only safe, classified M6 output. No raw lifecycle scripts,
// registry credentials, or untrusted executable package contents are persisted.
type StoredRisk struct {
	ScanID         string    `gorm:"column:scan_id;primaryKey" json:"scan_id"`
	AssessmentID   string    `gorm:"column:assessment_id;primaryKey" json:"assessment_id"`
	Ecosystem      string    `gorm:"column:ecosystem" json:"ecosystem"`
	PackageName    string    `gorm:"column:package_name" json:"package_name"`
	PackageVersion string    `gorm:"column:package_version" json:"package_version"`
	RegistryURL    string    `gorm:"column:registry_url" json:"registry_url"`
	Score          *int      `gorm:"column:score" json:"score"`
	RiskBand       string    `gorm:"column:risk_band" json:"risk_band"`
	ReviewPriority string    `gorm:"column:review_priority" json:"review_priority"`
	Provisional    bool      `gorm:"column:provisional" json:"provisional"`
	EvidenceStatus string    `gorm:"column:evidence_status" json:"evidence_status"`
	PriorityRank   int       `gorm:"column:priority_rank" json:"rank"`
	PayloadJSON    string    `gorm:"column:payload_json;type:jsonb" json:"-"`
	CreatedAt      time.Time `gorm:"column:created_at" json:"created_at"`
}

func (StoredRisk) TableName() string { return "scan_package_risks" }

type RiskAPIItem struct {
	StoredRisk
	Details PrioritizedRisk `json:"details"`
}

func (r StoredRisk) APIItem() (RiskAPIItem, error) {
	var details PrioritizedRisk
	if err := json.Unmarshal([]byte(r.PayloadJSON), &details); err != nil {
		return RiskAPIItem{}, fmt.Errorf("invalid stored assessment")
	}
	return RiskAPIItem{StoredRisk: r, Details: details}, nil
}

// ProcessScan loads trusted scanner inventory *from PostgreSQL*, applies a
// caller-owned trusted M6 policy/evidence, and atomically replaces previous
// scan-specific assessments. It rejects cross-owner scan IDs. Registry URLs
// are not inferred from PURLs: unknown registry stays unknown, avoiding false
// dependency-confusion flags. Never call with untrusted HTTP-supplied policy.
// Automatic orchestration is a separate scheduling concern.
func ProcessScan(ctx context.Context, db *gorm.DB, ownerID, scanID string, policy Policy, evidence []PackageEvidence, now time.Time) ([]PrioritizedRisk, error) {
	if db == nil || !m6UUID.MatchString(ownerID) || !m6UUID.MatchString(scanID) {
		return nil, fmt.Errorf("invalid M6 database context or identity")
	}
	var completed []PrioritizedRisk
	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var count int64
		if err := tx.Table("scans").Joins("JOIN projects ON projects.id = scans.project_id").Where("scans.id = ? AND projects.owner_id = ?", scanID, ownerID).Count(&count).Error; err != nil {
			return err
		}
		if count != 1 {
			return ErrScanNotFound
		}
		var rows []struct {
			Ecosystem string
			Name      string
			Version   string
		}
		if err := tx.Table("components").Select("ecosystem, name, version").Where("scan_id = ?", scanID).Order("ecosystem, name, version").Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			return ErrNoComponents
		}
		if len(rows) > 10000 {
			return fmt.Errorf("too many inventory components")
		}
		inventory := make([]Package, 0, len(rows))
		for _, r := range rows {
			inventory = append(inventory, Package{Ecosystem: r.Ecosystem, Name: r.Name, Version: r.Version})
		}
		ranked, err := PrioritizePackages(inventory, evidence, policy, now)
		if err != nil {
			return err
		}
		stored := make([]StoredRisk, 0, len(ranked))
		for _, r := range ranked {
			payload, err := json.Marshal(r)
			if err != nil {
				return err
			}
			stored = append(stored, StoredRisk{
				ScanID: scanID, AssessmentID: r.Assessment.ID,
				Ecosystem: r.Assessment.Package.Ecosystem, PackageName: r.Assessment.Package.Name,
				PackageVersion: r.Assessment.Package.Version, RegistryURL: r.Assessment.Package.RegistryURL,
				Score: r.Assessment.Score, RiskBand: string(r.Band), ReviewPriority: string(r.Priority),
				Provisional: r.Provisional, EvidenceStatus: r.Assessment.EvidenceStatus,
				PriorityRank: r.Rank, PayloadJSON: string(payload),
			})
		}
		if err := tx.Where("scan_id = ?", scanID).Delete(&StoredRisk{}).Error; err != nil {
			return err
		}
		if len(stored) > 0 {
			if err := tx.Create(&stored).Error; err != nil {
				return err
			}
		}
		completed = ranked
		return nil
	})
	if err != nil {
		return nil, err
	}
	return completed, nil
}
