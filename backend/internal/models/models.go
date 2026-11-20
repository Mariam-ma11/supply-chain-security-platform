// Package models contains GORM mappings for the versioned SQL schema.
// IMPORTANT: migrations/ is the sole source of truth for DDL. Never AutoMigrate in runtime.
package models

import (
	"encoding/json"
	"time"
)

// IDs are UUID strings. PostgreSQL generates them with gen_random_uuid().
type User struct {
	ID           string    `gorm:"type:uuid;primaryKey;default:gen_random_uuid()" json:"id"`
	Email        string    `gorm:"not null" json:"email"`
	DisplayName  *string   `json:"display_name,omitempty"`
	PasswordHash *string   `json:"-"` // Authentication belongs to M1.6; NEVER serialize hashes.
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type Project struct {
	ID            string    `gorm:"type:uuid;primaryKey;default:gen_random_uuid()" json:"id"`
	OwnerID       string    `gorm:"type:uuid;not null;index" json:"owner_id"`
	Owner         User      `gorm:"foreignKey:OwnerID" json:"-"`
	Name          string    `gorm:"not null" json:"name"`
	RepositoryURL string    `gorm:"not null" json:"repository_url"`
	DefaultBranch string    `gorm:"not null" json:"default_branch"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type Scan struct {
	ID            string     `gorm:"type:uuid;primaryKey;default:gen_random_uuid()" json:"id"`
	ProjectID     string     `gorm:"type:uuid;not null;index" json:"project_id"`
	Project       Project    `gorm:"foreignKey:ProjectID" json:"-"`
	CommitSHA     *string    `json:"commit_sha,omitempty"`
	Status        string     `gorm:"not null" json:"status"`
	ExecutionMode string     `gorm:"type:varchar(8);not null;default:none" json:"execution_mode"`
	StartedAt     *time.Time `json:"started_at,omitempty"`
	CompletedAt   *time.Time `json:"completed_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

type ScanTask struct {
	ID           string     `gorm:"type:uuid;primaryKey;default:gen_random_uuid()" json:"id"`
	ScanID       string     `gorm:"type:uuid;not null;index" json:"scan_id"`
	Scan         Scan       `gorm:"foreignKey:ScanID" json:"-"`
	ScannerType  string     `gorm:"not null" json:"scanner_type"`
	Status       string     `gorm:"not null" json:"status"`
	Attempt      int        `gorm:"not null;default:0" json:"attempt"`
	ErrorCode    *string    `json:"error_code,omitempty"`
	ErrorMessage *string    `json:"error_message,omitempty"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

type Component struct {
	ID        string    `gorm:"type:uuid;primaryKey;default:gen_random_uuid()" json:"id"`
	ScanID    string    `gorm:"type:uuid;not null;index" json:"scan_id"`
	Scan      Scan      `gorm:"foreignKey:ScanID" json:"-"`
	Name      string    `gorm:"not null" json:"name"`
	Version   string    `gorm:"not null" json:"version"`
	Ecosystem *string   `json:"ecosystem,omitempty"`
	PURL      *string   `gorm:"column:purl" json:"purl,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type Finding struct {
	ID               string     `gorm:"type:uuid;primaryKey;default:gen_random_uuid()" json:"id"`
	ScanID           string     `gorm:"type:uuid;not null;index" json:"scan_id"`
	Scan             Scan       `gorm:"foreignKey:ScanID" json:"-"`
	ScanTaskID       *string    `gorm:"type:uuid" json:"scan_task_id,omitempty"`
	ScanTask         *ScanTask  `gorm:"foreignKey:ScanTaskID" json:"-"`
	ComponentID      *string    `gorm:"type:uuid" json:"component_id,omitempty"`
	Component        *Component `gorm:"foreignKey:ComponentID" json:"-"`
	ScannerType      string     `gorm:"not null" json:"scanner_type"`
	Fingerprint      *string    `json:"fingerprint,omitempty"`
	ExternalID       *string    `json:"external_id,omitempty"`
	Title            string     `gorm:"not null" json:"title"`
	Description      *string    `json:"description,omitempty"`
	Category         string     `gorm:"not null" json:"category"`
	Severity         string     `gorm:"not null" json:"severity"`
	VulnerabilityID  *string    `json:"vulnerability_id,omitempty"`
	PackageName      *string    `json:"package_name,omitempty"`
	InstalledVersion *string    `json:"installed_version,omitempty"`
	FixedVersion     *string    `json:"fixed_version,omitempty"`
	FilePath         *string    `json:"file_path,omitempty"`
	LineNumber       *int       `json:"line_number,omitempty"`
	EvidenceRedacted *string    `json:"evidence_redacted,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

type SBOMDocument struct {
	ID           string    `gorm:"type:uuid;primaryKey;default:gen_random_uuid()" json:"id"`
	ScanID       string    `gorm:"type:uuid;not null;index" json:"scan_id"`
	Scan         Scan      `gorm:"foreignKey:ScanID" json:"-"`
	Format       string    `gorm:"not null" json:"format"`
	SpecVersion  string    `gorm:"not null" json:"spec_version"`
	RelativePath string    `gorm:"not null" json:"relative_path"`
	SHA256       *string   `gorm:"column:sha256" json:"sha256,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

// An assessment is computed by M6, NOT by the database layer.
type RiskAssessment struct {
	ID          string          `gorm:"type:uuid;primaryKey;default:gen_random_uuid()" json:"id"`
	ScanID      string          `gorm:"type:uuid;not null;uniqueIndex" json:"scan_id"`
	Scan        Scan            `gorm:"foreignKey:ScanID" json:"-"`
	RiskScore   *float64        `gorm:"type:numeric(5,2)" json:"risk_score,omitempty"`
	RiskLevel   string          `gorm:"not null" json:"risk_level"`
	Summary     json.RawMessage `gorm:"type:jsonb;serializer:json" json:"summary"`
	EvaluatedAt *time.Time      `json:"evaluated_at,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
}

func (User) TableName() string           { return "users" }
func (Project) TableName() string        { return "projects" }
func (Scan) TableName() string           { return "scans" }
func (ScanTask) TableName() string       { return "scan_tasks" }
func (Component) TableName() string      { return "components" }
func (Finding) TableName() string        { return "findings" }
func (SBOMDocument) TableName() string   { return "sbom_documents" }
func (RiskAssessment) TableName() string { return "risk_assessments" }
