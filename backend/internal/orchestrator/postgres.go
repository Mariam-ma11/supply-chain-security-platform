package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"scanova/backend/internal/m1risk"
	"scanova/backend/internal/models"
	"scanova/backend/pkg/scannercontract"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type PostgresStore struct {
	db           *gorm.DB
	mode         string
	artifactsDir string
}

func NewPostgresStore(db *gorm.DB) *PostgresStore { return &PostgresStore{db: db, mode: "mock"} }
func NewRealPostgresStore(db *gorm.DB, artifactsDir string) *PostgresStore {
	return &PostgresStore{db: db, mode: "real", artifactsDir: artifactsDir}
}

// Prepare locks the scan, checks owner access and creates all four tasks
// exactly once. Existing pending tasks can be enqueued again safely.
func (p *PostgresStore) Prepare(ctx context.Context, ownerID, scanID string) ([]string, error) {
	ids := make([]string, 0, 4)
	err := p.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var scan models.Scan
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("id = ? AND project_id IN (SELECT id FROM projects WHERE owner_id = ?)", scanID, ownerID).
			First(&scan).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if scan.Status != "pending" || (scan.ExecutionMode != "none" && scan.ExecutionMode != p.mode) {
			return ErrAlreadyScheduled
		}
		if err := tx.Model(&models.Scan{}).Where("id = ?", scanID).
			Update("execution_mode", p.mode).Error; err != nil {
			return err
		}
		var existing []models.ScanTask
		if err := tx.Where("scan_id = ?", scanID).Order("scanner_type").Find(&existing).Error; err != nil {
			return err
		}
		if len(existing) == 0 {
			for _, typ := range scannerTypes {
				item := models.ScanTask{ScanID: scanID, ScannerType: string(typ), Status: "pending"}
				if err := tx.Create(&item).Error; err != nil {
					return err
				}
				ids = append(ids, item.ID)
			}
		} else {
			if len(existing) != len(scannerTypes) {
				return fmt.Errorf("unexpected number of scan tasks")
			}
			for _, task := range existing {
				if task.Status != "pending" {
					return ErrAlreadyScheduled
				}
				ids = append(ids, task.ID)
			}
		}
		return nil
	})
	return ids, err
}

// Claim guarantees at-most-once execution even if a job is enqueued twice.
func (p *PostgresStore) Claim(ctx context.Context, taskID string) (models.ScanTask, models.Scan, error) {
	var task models.ScanTask
	var scan models.Scan
	err := p.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		now := time.Now().UTC()
		q := tx.Model(&models.ScanTask{}).Where("id = ? AND status = 'pending'", taskID).
			Updates(map[string]any{
				"status": "running", "attempt": gorm.Expr("attempt + 1"),
				"started_at": now, "updated_at": now,
			})
		if q.Error != nil {
			return q.Error
		}
		if q.RowsAffected == 0 {
			return ErrNotPending
		}
		if err := tx.Where("id = ?", taskID).First(&task).Error; err != nil {
			return err
		}
		if err := tx.Where("id = ?", task.ScanID).First(&scan).Error; err != nil {
			return err
		}
		update := map[string]any{"status": "running", "updated_at": now}
		if scan.StartedAt == nil {
			update["started_at"] = now
		}
		if err := tx.Model(&models.Scan{}).Where("id = ? AND status IN ('pending','running')", scan.ID).
			Updates(update).Error; err != nil {
			return err
		}
		return nil
	})
	return task, scan, err
}

// Finish performs the task update and scan aggregation in one transaction.
func (p *PostgresStore) Finish(ctx context.Context, taskID, status, code string) error {
	if status != "completed" && status != "failed" && status != "partial" {
		return fmt.Errorf("invalid task status")
	}
	return p.FinishWithResult(ctx, taskID, status, code, nil)
}

func (p *PostgresStore) FinishWithResult(ctx context.Context, taskID, status, code string, result *scannercontract.Result) error {
	if status != "completed" && status != "failed" && status != "partial" {
		return fmt.Errorf("invalid task status")
	}
	if p.mode == "real" && (status == "completed" || status == "partial") && result == nil {
		return fmt.Errorf("missing scanner payload")
	}
	return p.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var task models.ScanTask
		if err := tx.Where("id = ? AND status = 'running'", taskID).First(&task).Error; err != nil {
			return err
		}
		// M1_PERSISTENCE_FIX_V1: serialize real result persistence for a scan.
		// Dependency and SBOM may contain the same PURLs in different order.
		// Locking before any inserts avoids cross-worker unique-index contention.
		if p.mode == "real" {
			var lockedScan models.Scan
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
				Select("id").Where("id = ?", task.ScanID).First(&lockedScan).Error; err != nil {
				return err
			}
		}
		if result != nil {
			if p.mode != "real" || result.ScanID != task.ScanID || string(result.ScannerType) != task.ScannerType || string(result.Status) != status || result.Validate() != nil {
				return fmt.Errorf("invalid persisted scanner result")
			}
			if err := p.saveResult(tx, task, *result); err != nil {
				return err
			}
		}
		now := time.Now().UTC()
		updates := map[string]any{"status": status, "finished_at": now, "updated_at": now,
			"error_code": nil, "error_message": nil}
		if code != "" {
			// Only controlled codes: never persist raw scanner output/secrets.
			updates["error_code"] = code
			updates["error_message"] = "Scanner did not complete successfully"
		}
		q := tx.Model(&models.ScanTask{}).Where("id = ? AND status = 'running'", taskID).Updates(updates)
		if q.Error != nil {
			return q.Error
		}
		if q.RowsAffected == 0 {
			return ErrNotPending
		}
		return finalizeScan(tx, task.ScanID)
	})
}

func finalizeScan(tx *gorm.DB, scanID string) error {
	var scan models.Scan
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ?", scanID).First(&scan).Error; err != nil {
		return err
	}
	var tasks []models.ScanTask
	if err := tx.Where("scan_id = ?", scanID).Find(&tasks).Error; err != nil {
		return err
	}
	if len(tasks) == 0 {
		return nil
	}
	completed, failed, partial := 0, 0, 0
	for _, t := range tasks {
		switch t.Status {
		case "pending", "running":
			return nil
		case "completed":
			completed++
		case "failed", "cancelled":
			failed++
		case "partial":
			partial++
		default:
			return fmt.Errorf("unknown task status %s", t.Status)
		}
	}
	result := "partial"
	if completed == len(tasks) {
		result = "completed"
	}
	if failed == len(tasks) {
		result = "failed"
	}
	if partial > 0 {
		result = "partial"
	}
	now := time.Now().UTC()
	if err := tx.Model(&models.Scan{}).Where("id = ?", scanID).
		Updates(map[string]any{"status": result, "completed_at": now, "updated_at": now}).Error; err != nil {
		return err
	}
	if scan.ExecutionMode == "real" {
		return m1risk.Upsert(tx, scanID)
	}
	return nil
}

// Recover marks abandoned running jobs failed and resumes pending work. It is
// called for each orchestrator mode in local dev/test, before workers start.
func (p *PostgresStore) Recover(ctx context.Context) ([]string, error) {
	pending := make([]string, 0)
	err := p.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var running []models.ScanTask
		if err := tx.Where("status = 'running' AND scan_id IN (SELECT id FROM scans WHERE execution_mode = ?)", p.mode).Find(&running).Error; err != nil {
			return err
		}
		affected := make(map[string]bool)
		now := time.Now().UTC()
		for _, t := range running {
			if err := tx.Model(&models.ScanTask{}).Where("id = ? AND status = 'running'", t.ID).
				Updates(map[string]any{"status": "failed", "error_code": "INTERRUPTED",
					"error_message": "Worker interrupted by restart", "finished_at": now, "updated_at": now}).Error; err != nil {
				return err
			}
			affected[t.ScanID] = true
		}
		for id := range affected {
			if err := finalizeScan(tx, id); err != nil {
				return err
			}
		}
		var tasks []models.ScanTask
		if err := tx.Where("status = 'pending' AND scan_id IN (SELECT id FROM scans WHERE execution_mode = ?)", p.mode).Order("created_at, id").Find(&tasks).Error; err != nil {
			return err
		}
		for _, t := range tasks {
			pending = append(pending, t.ID)
		}
		return nil
	})
	return pending, err
}
