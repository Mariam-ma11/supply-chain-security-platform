// dependency-validate: offline M2.5 acceptance of a processed M2.3 JSON report.
// The output contains only aggregate counts and review warnings, never raw advisories.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"scanova/backend/internal/dependencyqa"
	"scanova/backend/internal/vulnerabilityprocessing"
)

func main() {
	input := flag.String("input", "", "path to the M2.3 JSON report")
	flag.Parse()
	if *input == "" {
		fmt.Fprintln(os.Stderr, "ERROR: --input is required")
		os.Exit(2)
	}
	if err := run(*input, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL: M2.5 report validation:", err)
		os.Exit(1)
	}
}
func run(path string, out io.Writer) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > 64<<20 {
		return errors.New("input must be a regular JSON file <= 64 MiB")
	}
	limited := io.LimitReader(f, 64<<20+1)
	var body struct {
		Analysis json.RawMessage `json:"analysis"`
	}
	data, err := io.ReadAll(limited)
	if err != nil {
		return err
	}
	if len(data) > 64<<20 {
		return errors.New("input too large")
	}
	if err = json.Unmarshal(data, &body); err != nil {
		return err
	}
	if len(body.Analysis) > 0 {
		data = body.Analysis
	}
	var report vulnerabilityprocessing.Report
	if err = json.Unmarshal(data, &report); err != nil {
		return err
	}
	result, err := dependencyqa.Validate(report)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}
