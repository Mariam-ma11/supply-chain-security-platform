// Package scanners wraps installed security CLIs. It never executes a shell or
// clones repositories. Its input is a pre-approved, local, immutable workspace.
package scanners

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"scanova/backend/internal/m3sbomcheck"
	"strings"

	"scanova/backend/pkg/scannercontract"
)

const maxReportBytes = 16 << 20

// Runner supports fake CLI tests without requiring installed binaries.
type Runner interface {
	Run(ctx context.Context, binary string, args ...string) ([]byte, error)
}
type OSRunner struct{}

func (OSRunner) Run(ctx context.Context, binary string, args ...string) ([]byte, error) {
	// Tool location is resolved from the operator-controlled executable PATH.
	// NEVER pass untrusted options/binary names into this function.
	c := exec.CommandContext(ctx, binary, args...)
	// Do not pass backend DB passwords or service credentials to scanners.
	allowed := []string{"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE", "XDG_CACHE_HOME", "XDG_CONFIG_HOME"}
	c.Env = make([]string, 0, len(allowed))
	for _, key := range allowed {
		if v, ok := os.LookupEnv(key); ok {
			c.Env = append(c.Env, key+"="+v)
		}
	}
	// Do not echo diagnostics: e.g. Gitleaks can print secret matches.
	var out limitedBuffer
	c.Stdout = &out
	c.Stderr = io.Discard
	err := c.Run()
	if out.overflow {
		return nil, fmt.Errorf("scanner output exceeded %d bytes", maxReportBytes)
	}
	return out.Bytes(), err
}

type limitedBuffer struct {
	bytes.Buffer
	overflow bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > maxReportBytes {
		b.overflow = true
		return len(p), errors.New("scanner output too large")
	}
	return b.Buffer.Write(p)
}

// Config is supplied by the operator, not the HTTP request.
// ContainerImage is an explicit image reference approved by the operator.
type Config struct {
	Runner          Runner
	ArtifactsDir    string
	ContainerImage  string
	SBOMEdges       []moduleEdge
	SBOMEdgesScanID string
}
type CLI struct {
	kind scannercontract.ScannerType
	cfg  Config
}

func New(kind scannercontract.ScannerType, cfg Config) (scannercontract.Scanner, error) {
	if !kind.Valid() {
		return nil, fmt.Errorf("invalid scanner type")
	}
	if cfg.Runner == nil {
		cfg.Runner = OSRunner{}
	}
	if !filepath.IsAbs(cfg.ArtifactsDir) {
		return nil, fmt.Errorf("artifact root must be absolute")
	}
	if kind == scannercontract.Container && cfg.ContainerImage != "" && !validImage(cfg.ContainerImage) {
		return nil, fmt.Errorf("invalid container image reference")
	}
	return &CLI{kind: kind, cfg: cfg}, nil
}
func (s *CLI) Type() scannercontract.ScannerType { return s.kind }

func (s *CLI) Run(ctx context.Context, req scannercontract.Request) (scannercontract.Result, error) {
	if req.ScannerType != s.kind {
		return scannercontract.Result{}, errors.New("scanner type mismatch")
	}
	if err := req.Validate(); err != nil {
		return scannercontract.Result{}, err
	}
	stat, err := os.Lstat(req.WorkspacePath)
	if err != nil || !stat.IsDir() || stat.Mode()&os.ModeSymlink != 0 {
		return scannercontract.Result{}, errors.New("workspace unavailable or not a directory")
	}
	if _, err := os.Stat(filepath.Join(req.WorkspacePath, ".git")); err != nil {
		return scannercontract.Result{}, errors.New("workspace must be an operator-staged git checkout")
	}
	result := scannercontract.Result{ContractVersion: scannercontract.ContractVersion, ScanID: req.ScanID, ScannerType: s.kind, Status: scannercontract.Completed, Findings: []scannercontract.Finding{}, Errors: []scannercontract.ScanError{}}
	switch s.kind {
	case scannercontract.Dependency:
		// No call analysis: OSV may otherwise invoke build toolchains.
		raw, runErr := s.cfg.Runner.Run(ctx, "osv-scanner", "scan", "source", "-r", "--format=json", "--no-call-analysis=go", req.WorkspacePath)
		if runErr != nil && !json.Valid(raw) {
			return result, errors.New("OSV scanner failed or produced unreadable output")
		}
		result.Findings, err = parseOSV(raw)
	case scannercontract.SBOM:
		raw, runErr := s.cfg.Runner.Run(ctx, "syft", "scan", "dir:"+req.WorkspacePath, "-o", "cyclonedx-json", "--quiet")
		if runErr != nil {
			return result, errors.New("Syft failed")
		}
		if len(s.cfg.SBOMEdges) > 0 && s.cfg.SBOMEdgesScanID == req.ScanID {
			raw, err = addSBOMDependencies(raw, s.cfg.SBOMEdges)
			if err != nil {
				return result, err
			}
		}
		raw, err = addWorkspaceGoModDependencyGraph(raw, req.WorkspacePath)
		if err != nil {
			return result, err
		}
		if _, _, err := sbomcheck.Inspect(raw, ""); err != nil {
			return result, err
		}
		result.Components, result.SBOM, err = parseAndSaveSBOM(raw, s.cfg.ArtifactsDir, req.ScanID)
	case scannercontract.Secret:
		// Gitleaks reports may contain sensitive metadata. Protect them in a private
		// temporary directory and delete before this method returns.
		private, makeErr := os.MkdirTemp("", "depscope-gitleaks-")
		if makeErr != nil {
			return result, errors.New("could not prepare secret scanner")
		}
		defer os.RemoveAll(private)
		if err := os.Chmod(private, 0700); err != nil {
			return result, err
		}
		report := filepath.Join(private, "report.json")
		_, runErr := s.cfg.Runner.Run(ctx, "gitleaks", "dir", req.WorkspacePath, "--report-format", "json", "--report-path", report, "--exit-code", "0", "--no-banner", "--redact=100")
		if runErr != nil {
			return result, errors.New("Gitleaks execution failed")
		}
		raw, readErr := readSmall(report)
		if readErr != nil {
			return result, errors.New("Gitleaks report unreadable")
		}
		result.Findings, err = parseGitleaksWorkspace(raw, req.WorkspacePath)
	case scannercontract.Container:
		if s.cfg.ContainerImage != "" {
			if err := m5ValidateImageReference(s.cfg.ContainerImage); err != nil {
				return result, err
			}
		}
		if s.cfg.ContainerImage == "" {
			return result, errors.New("container image not configured; set DEPSCOPE_CONTAINER_IMAGE")
		}
		raw, runErr := s.cfg.Runner.Run(ctx, "trivy", "image", "--quiet", "--format", "json", "--scanners", "vuln,misconfig", "--image-config-scanners", "misconfig", s.cfg.ContainerImage)
		if runErr != nil {
			return result, errors.New("Trivy image scan failed")
		}
		result.Findings, err = parseTrivy(raw)
	}
	if err != nil {
		return result, err
	}
	if err = result.Validate(); err != nil {
		return scannercontract.Result{}, fmt.Errorf("scanner contract: %w", err)
	}
	return result, nil
}
func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxReportBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxReportBytes {
		return nil, errors.New("report too large")
	}
	return data, nil
}
func fingerprint(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
func safeText(s string, n int) string {
	s = strings.TrimSpace(strings.ToValidUTF8(s, ""))
	if len(s) > n {
		s = s[:n]
	}
	return s
}
func find(severity scannercontract.Severity, category, id, title string) scannercontract.Finding {
	if !severity.Valid() {
		severity = scannercontract.Unknown
	}
	return scannercontract.Finding{ID: fingerprint(id), Title: safeText(title, 300), Severity: severity, Category: category}
}
func normalizeSeverity(v string) scannercontract.Severity {
	s := scannercontract.Severity(strings.ToUpper(strings.TrimSpace(v)))
	if s.Valid() {
		return s
	}
	return scannercontract.Unknown
}

var imagePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_./:@+-]{0,255}$`)

func validImage(s string) bool { return imagePattern.MatchString(s) && !strings.Contains(s, "..") }
func validUUID(s string) bool {
	return regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`).MatchString(s)
}
