// Package m1phase3 contains the Phase 3 integration layer for the DEPSCOPE Go backend.
// It is designed to be added without replacing existing M1, M2-M7 code.
package m1phase3

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

type ScannerType string

const (
	Dependencies      ScannerType = "dependencies"
	SBOM              ScannerType = "sbom"
	Secrets           ScannerType = "secrets"
	Containers        ScannerType = "containers"
	MaliciousPackages ScannerType = "malicious_packages"
)

var supported = map[ScannerType]struct{}{Dependencies: {}, SBOM: {}, Secrets: {}, Containers: {}, MaliciousPackages: {}}

func NormalizeTypes(raw []string) ([]ScannerType, error) {
	if len(raw) < 1 || len(raw) > 5 {
		return nil, errors.New("select between 1 and 5 scanners")
	}
	out := make([]ScannerType, 0, len(raw))
	seen := map[ScannerType]bool{}
	for _, v := range raw {
		s := ScannerType(strings.ToLower(strings.TrimSpace(v)))
		switch s {
		case "dependency":
			s = Dependencies
		case "secret":
			s = Secrets
		case "container":
			s = Containers
		}
		if _, ok := supported[s]; !ok {
			return nil, fmt.Errorf("unsupported scanner type: %s", v)
		}
		if seen[s] {
			return nil, fmt.Errorf("repeated scanner type: %s", s)
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, nil
}

type ScanStatus string

const (
	Queued    ScanStatus = "queued"
	Running   ScanStatus = "running"
	Completed ScanStatus = "completed"
	Partial   ScanStatus = "partial"
	Failed    ScanStatus = "failed"
)

type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
	Info     Severity = "info"
	Unknown  Severity = "unknown"
)

func severity(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return Critical
	case "high":
		return High
	case "medium", "moderate":
		return Medium
	case "low":
		return Low
	case "info", "informational":
		return Info
	default:
		return Unknown
	}
}

type Finding struct {
	FindingID   string      `json:"finding_id"`
	Type        string      `json:"finding_type"`
	Scanner     ScannerType `json:"scanner_type"`
	Severity    Severity    `json:"severity"`
	Title       string      `json:"title"`
	AdvisoryID  string      `json:"advisory_id,omitempty"`
	Package     string      `json:"package,omitempty"`
	Version     string      `json:"version,omitempty"`
	Location    string      `json:"location,omitempty"`
	Remediation string      `json:"remediation,omitempty"`
}
type Component struct {
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	PURL      string `json:"purl,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
}
type Result struct {
	Findings   []Finding   `json:"findings"`
	Components []Component `json:"components"`
}
type Task struct {
	Scanner        ScannerType `json:"scanner_type"`
	Status         ScanStatus  `json:"status"`
	FindingCount   int         `json:"finding_count"`
	ComponentCount int         `json:"component_count"`
	ErrorCode      string      `json:"error_code,omitempty"`
}
type Assessment struct {
	ScanID         string           `json:"scan_id"`
	ProjectID      string           `json:"project_id"`
	OwnerID        string           `json:"-"`
	CommitSHA      string           `json:"commit_sha,omitempty"`
	Status         ScanStatus       `json:"status"`
	Tasks          []Task           `json:"tasks"`
	Findings       []Finding        `json:"findings"`
	Components     []Component      `json:"components"`
	SeverityCounts map[Severity]int `json:"severity_counts"`
	Coverage       string           `json:"coverage"`
	Notice         string           `json:"notice,omitempty"`
	// No fabricated risk score: M6 must define and implement a defensible scoring model.
	Score      *float64  `json:"score"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
}

func NewUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

var shaRE = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

func ValidCommit(s string) bool { return shaRE.MatchString(s) }
func truncate(s string, size int) string {
	s = strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(s), "\r", " "), "\n", " ")
	if len(s) > size {
		return s[:size]
	}
	return s
}
