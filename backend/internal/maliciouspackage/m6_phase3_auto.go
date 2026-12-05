package maliciouspackage

import (
	"encoding/json"
	"fmt"
	"gorm.io/gorm"
	"os"
	"scanova/backend/internal/m6review"
	"strings"
	"time"
)

// AutoAssessSBOM runs in the existing SBOM result transaction, after validated
// inventory/document persistence. No network, package execution, or fake metadata.
// An operator explicitly enables the integration and supplies trusted names.
func AutoAssessSBOM(tx *gorm.DB, scanID string) error {
	if os.Getenv("DEPSCOPE_M6_INTEGRATION_ENABLED") != "true" {
		return nil
	}
	if tx == nil || !m6UUID.MatchString(scanID) {
		return fmt.Errorf("invalid M6 transaction")
	}
	var cs []m6review.Component
	if err := tx.Table("components").Select("name, version, COALESCE(purl, '') AS purl").Where("scan_id = ?", scanID).Limit(10001).Scan(&cs).Error; err != nil {
		return err
	}
	if len(cs) > 10000 {
		return fmt.Errorf("M6 inventory exceeds limit")
	}
	packages, _ := m6review.Inventory(cs)
	inv := make([]Package, 0, len(packages))
	for _, p := range packages {
		inv = append(inv, Package{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version})
	}
	policy := Policy{TrustedPackages: map[string][]string{}}
	// Explicit operator configuration, not extracted from the scanned repository.
	for _, name := range strings.Split(os.Getenv("DEPSCOPE_M6_TRUSTED_GO"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			policy.TrustedPackages["go"] = append(policy.TrustedPackages["go"], name)
		}
	}
	if len(policy.TrustedPackages["go"]) > 200 {
		return fmt.Errorf("M6 policy exceeds limit")
	}
	if err := tx.Where("scan_id = ?", scanID).Delete(&StoredRisk{}).Error; err != nil {
		return err
	}
	if len(inv) == 0 {
		return nil
	}
	ranked, err := PrioritizePackages(inv, nil, policy, time.Now().UTC())
	if err != nil {
		return err
	}
	stored := make([]StoredRisk, 0, len(ranked))
	for _, r := range ranked {
		payload, err := json.Marshal(r)
		if err != nil {
			return err
		}
		stored = append(stored, StoredRisk{ScanID: scanID, AssessmentID: r.Assessment.ID, Ecosystem: r.Assessment.Package.Ecosystem, PackageName: r.Assessment.Package.Name, PackageVersion: r.Assessment.Package.Version, RegistryURL: r.Assessment.Package.RegistryURL, Score: r.Assessment.Score, RiskBand: string(r.Band), ReviewPriority: string(r.Priority), Provisional: r.Provisional, EvidenceStatus: r.Assessment.EvidenceStatus, PriorityRank: r.Rank, PayloadJSON: string(payload)})
	}
	if len(stored) > 0 {
		return tx.CreateInBatches(&stored, 100).Error
	}
	return nil
}
