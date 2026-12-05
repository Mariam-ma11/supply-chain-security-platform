package m1phase3

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// Store persists scan results; the original M1 Go server can implement this
// interface using pgxpool, or use SQLStore with pgx/v5/stdlib.
type Store interface {
	Save(context.Context, Assessment) error
	Get(context.Context, string, string) (Assessment, error)
}

type SQLStore struct{ DB *sql.DB }

func (s SQLStore) Save(ctx context.Context, r Assessment) error {
	if s.DB == nil {
		return errors.New("database required")
	}
	if r.ScanID == "" || r.ProjectID == "" || r.OwnerID == "" {
		return errors.New("scan, project and owner required")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO m1_p3_scans(scan_id,project_id,owner_id,commit_sha,status,coverage,notice,started_at,finished_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, r.ScanID, r.ProjectID, r.OwnerID, r.CommitSHA, string(r.Status), r.Coverage, r.Notice, r.StartedAt, r.FinishedAt)
	if err != nil {
		return fmt.Errorf("persist scan: %w", err)
	}
	for _, t := range r.Tasks {
		_, err = tx.ExecContext(ctx, `INSERT INTO m1_p3_tasks(scan_id,scanner_type,status,finding_count,component_count,error_code) VALUES ($1,$2,$3,$4,$5,$6)`, r.ScanID, string(t.Scanner), string(t.Status), t.FindingCount, t.ComponentCount, t.ErrorCode)
		if err != nil {
			return fmt.Errorf("persist task: %w", err)
		}
	}
	for _, f := range r.Findings {
		_, err = tx.ExecContext(ctx, `INSERT INTO m1_p3_findings(scan_id,finding_id,scanner_type,finding_type,severity,title,advisory_id,package_name,package_version,safe_location,remediation) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, r.ScanID, f.FindingID, string(f.Scanner), f.Type, string(f.Severity), f.Title, f.AdvisoryID, f.Package, f.Version, f.Location, f.Remediation)
		if err != nil {
			return fmt.Errorf("persist finding: %w", err)
		}
	}
	for _, c := range r.Components {
		_, err = tx.ExecContext(ctx, `INSERT INTO m1_p3_components(scan_id,name,version,purl,ecosystem) VALUES ($1,$2,$3,$4,$5)`, r.ScanID, c.Name, c.Version, c.PURL, c.Ecosystem)
		if err != nil {
			return fmt.Errorf("persist component: %w", err)
		}
	}
	return tx.Commit()
}
func (s SQLStore) Get(ctx context.Context, scanID, ownerID string) (Assessment, error) {
	var a Assessment
	if s.DB == nil {
		return a, errors.New("database required")
	}
	if err := s.DB.QueryRowContext(ctx, `SELECT scan_id::text,project_id::text,owner_id::text,commit_sha,status,coverage,notice,started_at,finished_at FROM m1_p3_scans WHERE scan_id=$1 AND owner_id=$2`, scanID, ownerID).Scan(&a.ScanID, &a.ProjectID, &a.OwnerID, &a.CommitSHA, &a.Status, &a.Coverage, &a.Notice, &a.StartedAt, &a.FinishedAt); err != nil {
		return a, err
	}
	a.Score = nil
	a.Findings = []Finding{}
	a.Components = []Component{}
	a.Tasks = []Task{}
	a.SeverityCounts = map[Severity]int{}
	tasks, err := s.DB.QueryContext(ctx, `SELECT scanner_type,status,finding_count,component_count,error_code FROM m1_p3_tasks WHERE scan_id=$1 ORDER BY scanner_type`, scanID)
	if err != nil {
		return a, err
	}
	for tasks.Next() {
		var t Task
		if err = tasks.Scan(&t.Scanner, &t.Status, &t.FindingCount, &t.ComponentCount, &t.ErrorCode); err != nil {
			tasks.Close()
			return a, err
		}
		a.Tasks = append(a.Tasks, t)
	}
	err = tasks.Err()
	tasks.Close()
	if err != nil {
		return a, err
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT finding_id::text,scanner_type,finding_type,severity,title,advisory_id,package_name,package_version,safe_location,remediation FROM m1_p3_findings WHERE scan_id=$1 ORDER BY finding_id LIMIT 20000`, scanID)
	if err != nil {
		return a, err
	}
	for rows.Next() {
		var f Finding
		if err = rows.Scan(&f.FindingID, &f.Scanner, &f.Type, &f.Severity, &f.Title, &f.AdvisoryID, &f.Package, &f.Version, &f.Location, &f.Remediation); err != nil {
			rows.Close()
			return a, err
		}
		a.Findings = append(a.Findings, f)
		a.SeverityCounts[f.Severity]++
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return a, err
	}
	comps, err := s.DB.QueryContext(ctx, `SELECT name,version,purl,ecosystem FROM m1_p3_components WHERE scan_id=$1 ORDER BY name LIMIT 20000`, scanID)
	if err != nil {
		return a, err
	}
	for comps.Next() {
		var c Component
		if err = comps.Scan(&c.Name, &c.Version, &c.PURL, &c.Ecosystem); err != nil {
			comps.Close()
			return a, err
		}
		a.Components = append(a.Components, c)
	}
	err = comps.Err()
	comps.Close()
	return a, err
}

var _ Store = SQLStore{}
