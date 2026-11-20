// Command dbcheck performs a read-only database smoke test for M1.2.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"scanova/backend/internal/config"
	"scanova/backend/internal/database"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}
	db, err := database.Open(context.Background(), cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	expected := []string{"users", "projects", "scans", "scan_tasks", "components", "findings", "sbom_documents", "risk_assessments"}
	ctx := context.Background()
	for _, table := range expected {
		var found bool
		// Always use placeholders; identifiers here come from a hard-coded allowlist.
		if err := db.SQL.QueryRowContext(ctx,
			"SELECT to_regclass('public.' || $1) IS NOT NULL", table).Scan(&found); err != nil || !found {
			log.Fatalf("schema check failed for %s (run migrations): %v", table, err)
		}
		fmt.Printf("PASS table=%s\n", table)
	}
	fmt.Fprintln(os.Stdout, "M1.2 schema check: PASS (8/8 product tables)")
}
