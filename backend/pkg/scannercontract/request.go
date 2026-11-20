package scannercontract

import (
	"errors"
	"path/filepath"
	"strings"
)

type Request struct {
	ContractVersion string            `json:"contract_version"`
	ScanID          string            `json:"scan_id"`
	ProjectID       string            `json:"project_id"`
	ScannerType     ScannerType       `json:"scanner_type"`
	WorkspacePath   string            `json:"workspace_path"`
	Options         map[string]string `json:"options,omitempty"`
}

func (r Request) Validate() error {
	if r.ContractVersion != ContractVersion {
		return errors.New("unsupported contract version")
	}
	if strings.TrimSpace(r.ScanID) == "" || strings.TrimSpace(r.ProjectID) == "" {
		return errors.New("scan_id and project_id are required")
	}
	if !r.ScannerType.Valid() {
		return errors.New("unsupported scanner_type")
	}
	if !filepath.IsAbs(r.WorkspacePath) {
		return errors.New("workspace_path must be absolute")
	}
	if strings.ContainsRune(r.WorkspacePath, 0) {
		return errors.New("invalid workspace_path")
	}
	return nil
}
