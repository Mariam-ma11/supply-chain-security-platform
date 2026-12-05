package m1phase3

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

const maxToolBytes = 16 << 20

type boundedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.limit {
		return 0, errors.New("tool output exceeds size limit")
	}
	return b.Buffer.Write(p)
}

// RealCLIAdapter runs actual installed security tools, never shells or mock data.
// All source paths come from a trusted, operator-staged project checkout.
type RealCLIAdapter struct {
	Type          ScannerType
	WorkspaceRoot string
	Binary        string
}

func (a RealCLIAdapter) Kind() ScannerType { return a.Type }

var imageRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@/\-]{0,255}$`)

func validateStaging(root, workspace string) (string, error) {
	if strings.TrimSpace(root) == "" || strings.TrimSpace(workspace) == "" {
		return "", errors.New("staging root and workspace required")
	}
	rr, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("invalid staging root: %w", err)
	}
	pp, err := filepath.EvalSymlinks(workspace)
	if err != nil {
		return "", fmt.Errorf("invalid staged workspace: %w", err)
	}
	rel, err := filepath.Rel(rr, pp)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", errors.New("workspace outside staged root")
	}
	st, err := os.Stat(pp)
	if err != nil || !st.IsDir() {
		return "", errors.New("workspace is not a directory")
	}
	if _, err = os.Lstat(filepath.Join(pp, ".git")); err != nil {
		return "", errors.New("workspace must be operator-staged git checkout")
	}
	return pp, nil
}
func (a RealCLIAdapter) Run(ctx context.Context, t Target) (Result, error) {
	if a.Type == MaliciousPackages {
		return Result{}, errors.New("M6 malicious-package adapter must be explicitly registered")
	}
	workspace, err := validateStaging(a.WorkspaceRoot, t.Workspace)
	if err != nil {
		return Result{}, err
	}
	bin := a.Binary
	if bin == "" {
		switch a.Type {
		case Dependencies:
			bin = "osv-scanner"
		case SBOM:
			bin = "syft"
		case Secrets:
			bin = "gitleaks"
		case Containers:
			bin = "trivy"
		default:
			return Result{}, errors.New("unsupported real tool")
		}
	}
	if _, err = exec.LookPath(bin); err != nil {
		return Result{}, fmt.Errorf("required scanner %s is not installed: %w", bin, err)
	}
	temp, err := os.MkdirTemp("", "depscope-p3-*")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(temp)
	if err = os.Chmod(temp, 0700); err != nil {
		return Result{}, err
	}
	var args []string
	switch a.Type {
	case Dependencies:
		args = []string{"scan", "source", "-r", "--format=json", "--no-call-analysis=go"}
	case SBOM:
		args = []string{"scan", "dir:" + workspace, "-o", "cyclonedx-json", "--quiet"}
	case Secrets:
		args = []string{"dir", workspace, "--report-format", "json", "--report-path", filepath.Join(temp, "gitleaks.json"), "--exit-code", "0"}
	case Containers:
		if !imageRE.MatchString(t.Image) || strings.Contains(t.Image, "..") {
			return Result{}, errors.New("container image not approved")
		}
		args = []string{"image", "--quiet", "--format", "json", "--scanners", "vuln,misconfig", t.Image}
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = workspace
	// No inherited secrets, cloud tokens, or private runtime configuration.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + temp, "TMPDIR=" + temp, "LANG=C"}
	stdout := &boundedBuffer{limit: maxToolBytes}
	stderr := &boundedBuffer{limit: 8 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err = cmd.Run(); err != nil {
		// Do NOT return raw stdout/stderr, which might include credentials.
		return Result{}, fmt.Errorf("%s execution failed: %w", a.Type, err)
	}
	data := stdout.Bytes()
	if a.Type == Secrets {
		file, err := os.Open(filepath.Join(temp, "gitleaks.json"))
		if errors.Is(err, os.ErrNotExist) {
			return Result{Findings: []Finding{}}, nil
		}
		if err != nil {
			return Result{}, err
		}
		defer file.Close()
		data, err = io.ReadAll(io.LimitReader(file, maxToolBytes+1))
		if err != nil || len(data) > maxToolBytes {
			return Result{}, errors.New("gitleaks result too large")
		}
	}
	return ParseScannerResult(a.Type, data)
}

func ParseScannerResult(kind ScannerType, data []byte) (Result, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return Result{}, errors.New("scanner did not produce JSON output")
	}
	switch kind {
	case Dependencies:
		return parseOSV(data)
	case SBOM:
		return parseSyft(data)
	case Secrets:
		return parseGitleaks(data)
	case Containers:
		return parseTrivy(data)
	default:
		return Result{}, errors.New("parser for scanner type unavailable")
	}
}
func parseOSV(data []byte) (Result, error) {
	var doc struct {
		Results []struct {
			Packages []struct {
				Package         struct{ Name, Version, Ecosystem string } `json:"package"`
				Vulnerabilities []struct {
					ID, Summary      string
					DatabaseSpecific struct {
						Severity string `json:"severity"`
					} `json:"database_specific"`
				} `json:"vulnerabilities"`
			} `json:"packages"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return Result{}, err
	}
	out := Result{Findings: []Finding{}}
	for _, r := range doc.Results {
		for _, p := range r.Packages {
			for _, v := range p.Vulnerabilities {
				id, _ := NewUUID()
				out.Findings = append(out.Findings, Finding{FindingID: id, Type: "dependency_vulnerability", Scanner: Dependencies, Severity: severity(v.DatabaseSpecific.Severity), Title: truncate(v.Summary, 240), AdvisoryID: truncate(v.ID, 100), Package: truncate(p.Package.Name, 150), Version: truncate(p.Package.Version, 80)})
			}
		}
	}
	return out, nil
}
func parseSyft(data []byte) (Result, error) {
	// CycloneDX SBOM components; this is inventory data, not vulnerability counts.
	var raw struct {
		Components []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			PURL    string `json:"purl"`
			Type    string `json:"type"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return Result{}, err
	}
	out := Result{Components: make([]Component, 0, len(raw.Components))}
	for _, c := range raw.Components {
		out.Components = append(out.Components, Component{Name: truncate(c.Name, 160), Version: truncate(c.Version, 80), PURL: truncate(c.PURL, 350), Ecosystem: truncate(c.Type, 80)})
	}
	return out, nil
}
func parseGitleaks(data []byte) (Result, error) {
	var raw []struct {
		RuleID      string `json:"RuleID"`
		Description string `json:"Description"`
		File        string `json:"File"`
		StartLine   int    `json:"StartLine"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return Result{}, err
	}
	out := Result{Findings: make([]Finding, 0, len(raw))}
	for _, r := range raw {
		id, _ := NewUUID()
		// NEVER read Secret, Match, Fingerprint, surrounding code, or raw credentials.
		name := truncate(r.RuleID, 140)
		if name == "" {
			name = "Potential exposed secret"
		}
		loc := filepath.Base(r.File)
		if r.StartLine > 0 {
			loc = fmt.Sprintf("%s:%d", loc, r.StartLine)
		}
		out.Findings = append(out.Findings, Finding{FindingID: id, Type: "secret", Scanner: Secrets, Severity: Unknown, Title: name, Location: truncate(loc, 250), Remediation: "Revoke or rotate the affected credential; remove it from source history."})
	}
	return out, nil
}
func parseTrivy(data []byte) (Result, error) {
	var doc struct {
		Results []struct {
			Target            string                                                                                       `json:"Target"`
			Vulnerabilities   []struct{ VulnerabilityID, PkgName, InstalledVersion, FixedVersion, Severity, Title string } `json:"Vulnerabilities"`
			Misconfigurations []struct{ ID, Title, Severity, Resolution string }                                           `json:"Misconfigurations"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return Result{}, err
	}
	out := Result{Findings: []Finding{}}
	for _, r := range doc.Results {
		for _, v := range r.Vulnerabilities {
			id, _ := NewUUID()
			out.Findings = append(out.Findings, Finding{FindingID: id, Type: "container_vulnerability", Scanner: Containers, Severity: severity(v.Severity), Title: truncate(v.Title, 200), AdvisoryID: truncate(v.VulnerabilityID, 100), Package: truncate(v.PkgName, 150), Version: truncate(v.InstalledVersion, 80), Location: truncate(r.Target, 160), Remediation: truncate("Fixed version: "+v.FixedVersion, 140)})
		}
		for _, v := range r.Misconfigurations {
			id, _ := NewUUID()
			out.Findings = append(out.Findings, Finding{FindingID: id, Type: "container_misconfiguration", Scanner: Containers, Severity: severity(v.Severity), Title: truncate(v.Title, 200), AdvisoryID: truncate(v.ID, 100), Location: truncate(r.Target, 160), Remediation: truncate(v.Resolution, 450)})
		}
	}
	return out, nil
}
