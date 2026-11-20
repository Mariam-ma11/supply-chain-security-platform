// Command dependency-inventory produces a read-only JSON inventory for M2.1.
// Example: go run ./cmd/dependency-inventory --workspace /absolute/project
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"scanova/backend/internal/dependencyinventory"
)

func main() {
	workspace := flag.String("workspace", "", "absolute path to trusted local checkout")
	pretty := flag.Bool("pretty", true, "indent JSON")
	flag.Parse()
	if *workspace == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: dependency-inventory --workspace /absolute/trusted/project [--pretty=false]")
		os.Exit(2)
	}
	report, err := dependencyinventory.Analyze(*workspace)
	if err != nil {
		fmt.Fprintln(os.Stderr, "inventory failed:", err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(true)
	if *pretty {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(report); err != nil {
		fmt.Fprintln(os.Stderr, "JSON output failed:", err)
		os.Exit(1)
	}
}
