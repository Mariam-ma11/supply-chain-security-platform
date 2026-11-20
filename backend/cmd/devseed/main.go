// devseed creates/returns a local demo user to satisfy projects.owner_id.
// This does NOT create authentication credentials and MUST NOT run in production.
package main

import (
	"context"
	"fmt"
	"os"
	"scanova/backend/internal/config"
	"scanova/backend/internal/database"
	"scanova/backend/internal/models"
	"strings"
	"time"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		die("configuration invalid")
	}
	if cfg.Environment != "development" && cfg.Environment != "test" {
		die("devseed only allowed in development/test")
	}
	if cfg.DatabaseURL == "" {
		die("DATABASE_URL must be set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := database.Open(ctx, cfg)
	if err != nil {
		die("could not connect to local database")
	}
	defer conn.Close()
	email := "local-developer@depscope.test"
	var user models.User
	lookup := conn.DB.WithContext(ctx).Where("lower(email) = ?", strings.ToLower(email)).Limit(1).Find(&user)
	if lookup.Error != nil {
		die("failed to query local developer user")
	}
	if lookup.RowsAffected == 0 {
		// ON CONFLICT lower(email) keeps devseed safe to rerun concurrently.
		err = conn.DB.WithContext(ctx).Raw(`INSERT INTO users(email, display_name) VALUES (?, ?) ON CONFLICT (lower(email)) DO UPDATE SET email=EXCLUDED.email RETURNING id`, email, "DEPSCOPE Local Developer").Scan(&user).Error
		if err != nil {
			die("failed to create local developer user")
		}
	}
	if user.ID == "" {
		die("could not retrieve local user id")
	}
	fmt.Println(user.ID)
}
func die(message string) { fmt.Fprintln(os.Stderr, message); os.Exit(1) }
