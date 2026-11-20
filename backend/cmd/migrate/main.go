// Versioned database migrations: go run ./cmd/migrate up|version|down 1
package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: go run ./cmd/migrate up | version | down <N>")
	}
	dsn := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dsn == "" {
		return errors.New("DATABASE_URL must be set (do not commit it)")
	}
	path := os.Getenv("MIGRATIONS_PATH")
	if path == "" {
		path = "migrations"
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve migrations directory: %w", err)
	}
	m, err := migrate.New("file://"+filepath.ToSlash(absolute), dsn)
	if err != nil {
		return errors.New("failed to initialize migration tool (check PostgreSQL and migration files)")
	}
	defer func() { _, _ = m.Close() }()

	switch args[0] {
	case "up":
		if len(args) != 1 {
			return errors.New("usage: up")
		}
		err = m.Up()
	case "version":
		if len(args) != 1 {
			return errors.New("usage: version")
		}
		version, dirty, e := m.Version()
		if e != nil {
			return fmt.Errorf("cannot read migration version: %w", e)
		}
		fmt.Printf("migration version=%d dirty=%t\n", version, dirty)
		return nil
	case "down":
		if len(args) != 2 {
			return errors.New("usage: down <positive-number-of-steps>")
		}
		if os.Getenv("APP_ENV") == "production" || os.Getenv("MIGRATIONS_ALLOW_DOWN") != "1" {
			return errors.New("down is disabled; requires non-production and MIGRATIONS_ALLOW_DOWN=1")
		}
		n, e := strconv.Atoi(args[1])
		if e != nil || n < 1 {
			return errors.New("down count must be positive")
		}
		err = m.Steps(-n)
	default:
		return errors.New("unknown migration operation")
	}
	if errors.Is(err, migrate.ErrNoChange) {
		fmt.Println("no migrations to apply")
		return nil
	}
	if err != nil {
		return fmt.Errorf("migration failed: %w", err)
	}
	fmt.Println("migration successful")
	return nil
}
