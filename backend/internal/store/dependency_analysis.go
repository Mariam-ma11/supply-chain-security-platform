package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// GetDependencyAnalysis enforces exactly the same scan ownership as GetScan.
// The report is absent for old M1.5 scans and mock runs.
func (s *Postgres) GetDependencyAnalysis(ctx context.Context, ownerID, scanID string) (json.RawMessage, error) {
	if _, err := s.scopedScan(ctx, ownerID, scanID); err != nil {
		return nil, err
	}
	var raw string
	err := s.db.WithContext(ctx).Raw(`SELECT payload::text FROM dependency_analysis_reports WHERE scan_id = ?`, scanID).Row().Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !json.Valid([]byte(raw)) {
		return nil, errors.New("invalid stored dependency report")
	}
	return json.RawMessage(raw), nil
}
