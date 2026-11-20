-- SCANOVA M1.2 | PostgreSQL 16 | The schema is managed exclusively by golang-migrate.
-- This migration is applied to a new, empty SCANOVA database.
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(320) NOT NULL,
    display_name VARCHAR(120),
    password_hash TEXT, -- M1.6 authentication; not used in M1.2
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_users_email CHECK (length(trim(email)) > 3)
);
CREATE UNIQUE INDEX uq_users_email_lower ON users (lower(email));

CREATE TABLE projects (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    name VARCHAR(200) NOT NULL CHECK (length(trim(name)) > 0),
    repository_url TEXT NOT NULL CHECK (length(trim(repository_url)) > 0),
    default_branch VARCHAR(255) NOT NULL DEFAULT 'main' CHECK (length(trim(default_branch)) > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_projects_owner_created ON projects(owner_id, created_at DESC);

CREATE TABLE scans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    commit_sha VARCHAR(64),
    status VARCHAR(16) NOT NULL DEFAULT 'pending',
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_scans_status CHECK (status IN ('pending','running','completed','partial','failed','cancelled')),
    CONSTRAINT chk_scans_time_order CHECK (completed_at IS NULL OR started_at IS NULL OR completed_at >= started_at)
);
CREATE INDEX idx_scans_project_created ON scans(project_id, created_at DESC);
CREATE INDEX idx_scans_status ON scans(status);

CREATE TABLE scan_tasks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    scanner_type VARCHAR(16) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'pending',
    attempt INTEGER NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    error_code VARCHAR(100),
    error_message TEXT,
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_scan_tasks_scan_scanner UNIQUE (scan_id, scanner_type),
    CONSTRAINT chk_scan_tasks_scanner CHECK (scanner_type IN ('dependency','sbom','secret','container')),
    CONSTRAINT chk_scan_tasks_status CHECK (status IN ('pending','running','completed','partial','failed','cancelled')),
    CONSTRAINT chk_scan_tasks_time_order CHECK (finished_at IS NULL OR started_at IS NULL OR finished_at >= started_at)
);
CREATE INDEX idx_scan_tasks_scan_status ON scan_tasks(scan_id, status);

CREATE TABLE components (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(trim(name)) > 0),
    version TEXT NOT NULL CHECK (length(trim(version)) > 0),
    ecosystem VARCHAR(80),
    purl TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_components_scan_id ON components(scan_id);
CREATE UNIQUE INDEX uq_components_scan_purl ON components(scan_id, purl) WHERE purl IS NOT NULL;

CREATE TABLE findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    scan_task_id UUID REFERENCES scan_tasks(id) ON DELETE SET NULL,
    component_id UUID REFERENCES components(id) ON DELETE SET NULL,
    scanner_type VARCHAR(16) NOT NULL,
    fingerprint TEXT,
    external_id TEXT,
    title TEXT NOT NULL CHECK (length(trim(title)) > 0),
    description TEXT,
    category VARCHAR(120) NOT NULL CHECK (length(trim(category)) > 0),
    severity VARCHAR(16) NOT NULL,
    vulnerability_id TEXT,
    package_name TEXT,
    installed_version TEXT,
    fixed_version TEXT,
    file_path TEXT,
    line_number INTEGER CHECK (line_number IS NULL OR line_number > 0),
    evidence_redacted TEXT, -- redacted only: NEVER raw keys, tokens or secrets
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_findings_scanner CHECK (scanner_type IN ('dependency','sbom','secret','container')),
    CONSTRAINT chk_findings_severity CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO','UNKNOWN'))
);
CREATE INDEX idx_findings_scan_severity ON findings(scan_id, severity);
CREATE INDEX idx_findings_scan_scanner ON findings(scan_id, scanner_type);
CREATE INDEX idx_findings_task_id ON findings(scan_task_id);
CREATE INDEX idx_findings_component_id ON findings(component_id);
CREATE UNIQUE INDEX uq_findings_fingerprint ON findings(scan_id, scanner_type, fingerprint) WHERE fingerprint IS NOT NULL;

CREATE TABLE sbom_documents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    format VARCHAR(40) NOT NULL DEFAULT 'cyclonedx-json',
    spec_version VARCHAR(20) NOT NULL,
    relative_path TEXT NOT NULL CHECK (length(trim(relative_path)) > 0),
    sha256 VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_sbom_documents_scan_format UNIQUE(scan_id, format),
    CONSTRAINT chk_sbom_documents_format CHECK (format = 'cyclonedx-json'),
    CONSTRAINT chk_sbom_sha256 CHECK (sha256 IS NULL OR sha256 ~ '^[a-f0-9]{64}$')
);

CREATE TABLE risk_assessments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
    risk_score NUMERIC(5,2) CHECK (risk_score IS NULL OR (risk_score >= 0 AND risk_score <= 100)),
    risk_level VARCHAR(16) NOT NULL DEFAULT 'UNKNOWN',
    summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    evaluated_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_risk_level CHECK (risk_level IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO','UNKNOWN'))
);
