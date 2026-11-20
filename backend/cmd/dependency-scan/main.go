// Command dependency-scan performs a local M2.2 inventory + OSV security scan.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"scanova/backend/internal/dependencyscan"
	"scanova/backend/internal/scanners"
	"scanova/backend/pkg/scannercontract"
	"time"
)

func main() {
	workspace := flag.String("workspace", "", "absolute path to a trusted local git checkout")
	timeout := flag.Duration("timeout", 180*time.Second, "OSV scan timeout; maximum 10 minutes")
	pretty := flag.Bool("pretty", true, "pretty print JSON")
	flag.Parse()
	if !filepath.IsAbs(*workspace) || flag.NArg() > 0 || *timeout <= 0 || *timeout > 10*time.Minute {
		fmt.Fprintln(os.Stderr, "usage: dependency-scan --workspace /absolute/trusted/checkout [--timeout 180s] [--pretty=false]")
		os.Exit(2)
	}
	adapter, err := scanners.New(scannercontract.Dependency, scanners.Config{Runner: scanners.OSRunner{}, ArtifactsDir: os.TempDir()})
	if err != nil {
		fmt.Fprintln(os.Stderr, "scanner setup failed:", err)
		os.Exit(1)
	}
	engine, err := dependencyscan.New(adapter)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scanner setup failed:", err)
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	report, err := engine.Run(ctx, *workspace)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dependency scan failed:", err)
		os.Exit(1)
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(true)
	if *pretty {
		encoder.SetIndent("", "  ")
	}
	if err := encoder.Encode(report); err != nil {
		fmt.Fprintln(os.Stderr, "report write failed:", err)
		os.Exit(1)
	}
	if report.ScannerStatus == scannercontract.Partial {
		os.Exit(3)
	}
}
