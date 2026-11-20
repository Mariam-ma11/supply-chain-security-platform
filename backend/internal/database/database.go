// Package database owns the PostgreSQL connection lifecycle and readiness check.
package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"scanova/backend/internal/config"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

type Connection struct {
	DB  *gorm.DB
	SQL *sql.DB
}

func Open(ctx context.Context, cfg config.Config) (*Connection, error) {
	if cfg.DatabaseURL == "" {
		return nil, errors.New("DATABASE_URL is not configured")
	}
	// Never log a DSN: it may contain a database password.
	db, err := gorm.Open(postgres.Open(cfg.DatabaseURL), &gorm.Config{
		DisableAutomaticPing: true,
		// Explicit versioned SQL migrations own the schema, not GORM AutoMigrate.
	})
	if err != nil {
		return nil, errors.New("PostgreSQL driver initialization failed")
	}
	sqlDB, err := db.DB()
	if err != nil {
		return nil, errors.New("could not access PostgreSQL connection pool")
	}
	sqlDB.SetMaxOpenConns(cfg.DBMaxOpenConns)
	sqlDB.SetMaxIdleConns(cfg.DBMaxIdleConns)
	sqlDB.SetConnMaxLifetime(cfg.DBConnMaxLifetime)
	pingCtx, cancel := context.WithTimeout(ctx, cfg.DBConnectTimeout)
	defer cancel()
	if err := sqlDB.PingContext(pingCtx); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("PostgreSQL ping failed (verify DATABASE_URL and server availability): %w", redactConnectionError(err))
	}
	return &Connection{DB: db, SQL: sqlDB}, nil
}

// Avoid returning driver errors that could accidentally contain credentials.
func redactConnectionError(err error) error {
	_ = err
	return errors.New("connection unavailable or authentication failed")
}
func (c *Connection) Close() error {
	if c == nil || c.SQL == nil {
		return nil
	}
	return c.SQL.Close()
}

func (c *Connection) Check(ctx context.Context) error {
	if c == nil || c.SQL == nil {
		return errors.New("database not configured")
	}
	pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := c.SQL.PingContext(pingCtx); err != nil {
		return errors.New("database unavailable")
	}
	return nil
}
