package main

import (
	"context"
	"database/sql"
	"errors"
	_ "github.com/jackc/pgx/v5/stdlib"
	"net/url"
	"os"
	"time"
)

func verifyDB(scanID string, expected int) error {
	dsn := os.Getenv("DATABASE_URL")
	u, e := url.Parse(dsn)
	if e != nil || u == nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || (u.Hostname() != "127.0.0.1" && u.Hostname() != "::1") || u.Port() == "" {
		return errors.New("local postgres URL required")
	}
	// Reject alternate host/port routing through connection parameters.
	for k := range u.Query() {
		if k != "sslmode" {
			return errors.New("unexpected connection parameter")
		}
	}
	db, e := sql.Open("pgx", dsn)
	if e != nil {
		return e
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, e := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var count, rows int
	e = tx.QueryRowContext(ctx, `SELECT count(*), COALESCE(max(jsonb_array_length(payload->'findings')), -1) FROM dependency_analysis_reports WHERE scan_id=$1`, scanID).Scan(&rows, &count)
	if e != nil || rows != 1 || count != expected {
		return errors.New("report count mismatch")
	}
	return tx.Commit()
}
