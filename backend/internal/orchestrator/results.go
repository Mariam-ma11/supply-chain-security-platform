package orchestrator

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"scanova/backend/internal/m2reconcile"
	"scanova/backend/internal/maliciouspackage"
	"scanova/backend/internal/vulnerabilityprocessing"
	"sort"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"scanova/backend/internal/models"
	"scanova/backend/pkg/scannercontract"
)

// saveResult is called only inside the task-finalization transaction.
// Raw stdout/stderr or secret values must never reach this method.
func (p *PostgresStore) saveResult(tx *gorm.DB, task models.ScanTask, r scannercontract.Result) error {
	if len(r.Findings) > 10000 || len(r.Components) > 30000 {
		return fmt.Errorf("scanner result exceeds configured record limits")
	}
	// M1_PERSISTENCE_FIX_V1: deterministic ordering and batch writes reduce
	// unique-PURL contention and DB round trips for large SBOM inventories.
	components := make([]models.Component, 0, len(r.Components))
	for _, component := range r.Components {
		eco := strings.TrimSpace(component.Ecosystem)
		var ecosystem *string
		if eco != "" {
			ecosystem = &eco
		}
		var purl *string
		if component.PURL != "" {
			v := component.PURL
			purl = &v
		}
		components = append(components, models.Component{ScanID: task.ScanID,
			Name: component.Name, Version: component.Version, Ecosystem: ecosystem, PURL: purl})
	}
	sort.Slice(components, func(i, j int) bool {
		key := func(c models.Component) string {
			if c.PURL != nil {
				return *c.PURL
			}
			return c.Name + "@" + c.Version
		}
		return key(components[i]) < key(components[j])
	})
	if len(components) > 0 {
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).
			CreateInBatches(&components, 200).Error; err != nil {
			return err
		}
	}
	findings := make([]models.Finding, 0, len(r.Findings))
	for _, item := range r.Findings {
		// ID and context are turned into a deterministic fingerprint. This
		// prevents duplicates without trusting external IDs as database keys.
		fpRaw := string(r.ScannerType) + "|" + item.ID + "|" + item.PackageName + "|" + item.InstalledVersion + "|" + item.FilePath
		sum := sha256.Sum256([]byte(fpRaw))
		fp := hex.EncodeToString(sum[:])
		scanner := string(r.ScannerType)
		category := item.Category
		title := item.Title
		var pkg, installed, fixed, vuln, path, evidence *string
		pkg = asPtr(item.PackageName)
		installed = asPtr(item.InstalledVersion)
		fixed = asPtr(item.FixedVersion)
		vuln = asPtr(item.VulnerabilityID)
		path = asPtr(item.FilePath)
		if r.ScannerType == scannercontract.Secret {
			evidence = asPtr("[REDACTED]")
		} else {
			// EvidenceRedacted is not needed for package-based findings.
			evidence = nil
		}
		var line *int
		if item.LineNumber > 0 {
			n := item.LineNumber
			line = &n
		}
		finding := models.Finding{ScanID: task.ScanID, ScanTaskID: &task.ID, ScannerType: scanner,
			Fingerprint: &fp, Title: title, Category: category, Severity: string(item.Severity),
			PackageName: pkg, InstalledVersion: installed, FixedVersion: fixed, VulnerabilityID: vuln,
			FilePath: path, LineNumber: line, EvidenceRedacted: evidence}
		findings = append(findings, finding)
	}
	if len(findings) > 0 {
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).
			CreateInBatches(&findings, 200).Error; err != nil {
			return err
		}
	}

	if len(r.DependencyAnalysis) > 0 {
		identities := make([]m2reconcile.Finding, 0, len(r.Findings))
		for _, item := range r.Findings {
			identities = append(identities, m2reconcile.Finding{ID: item.ID, Advisory: item.VulnerabilityID, Name: item.PackageName, Version: item.InstalledVersion, Severity: string(item.Severity)})
		}
		if err := m2reconcile.ValidateFindings(identities); err != nil {
			return err
		}

		if r.ScannerType != scannercontract.Dependency || len(r.DependencyAnalysis) > 4<<20 {
			return fmt.Errorf("invalid dependency report size or type")
		}
		var report vulnerabilityprocessing.Report
		if err := json.Unmarshal(r.DependencyAnalysis, &report); err != nil || report.SchemaVersion != vulnerabilityprocessing.SchemaVersion || len(report.Findings) != len(r.Findings) {
			return fmt.Errorf("invalid dependency report schema/count")
		}
		// The report and normalized findings are committed/rolled back together.
		if err := tx.Exec(`INSERT INTO dependency_analysis_reports (scan_id,schema_version,payload)
        VALUES (?,?,CAST(? AS JSONB)) ON CONFLICT (scan_id) DO NOTHING`,
			task.ScanID, report.SchemaVersion, string(r.DependencyAnalysis)).Error; err != nil {
			return err
		}
	}
	if r.SBOM != nil {
		if p.artifactsDir == "" {
			return fmt.Errorf("artifact root not set")
		}
		rel := r.SBOM.RelativePath
		if !filepath.IsLocal(rel) || filepath.Base(rel) != "bom.cdx.json" || filepath.Base(filepath.Dir(rel)) != task.ScanID {
			return fmt.Errorf("invalid SBOM artifact location")
		}
		full := filepath.Join(p.artifactsDir, rel)
		resolved, err := filepath.EvalSymlinks(full)
		if err != nil || resolved != full {
			return fmt.Errorf("SBOM path must not contain symlinks")
		}
		f, err := os.Open(full)
		if err != nil {
			return fmt.Errorf("SBOM artifact missing")
		}
		hasher := sha256.New()
		n, copyErr := io.Copy(hasher, io.LimitReader(f, 16<<20+1))
		_ = f.Close()
		if copyErr != nil || n > (16<<20) {
			return fmt.Errorf("SBOM artifact unreadable/oversized")
		}
		digest := hex.EncodeToString(hasher.Sum(nil))
		document := models.SBOMDocument{ScanID: task.ScanID, Format: r.SBOM.Format, SpecVersion: r.SBOM.Version,
			RelativePath: rel, SHA256: &digest}
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&document).Error; err != nil {
			return err
		}

		if err := maliciouspackage.AutoAssessSBOM(tx, task.ScanID); err != nil {
			return fmt.Errorf("M6 package review failed: %w", err)
		}
	}
	return nil
}
func asPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
