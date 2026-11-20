-- M6 supply-chain heuristic risk assessments; not CVSS or malware verdicts.
CREATE TABLE scan_package_risks (
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    assessment_id VARCHAR(64) NOT NULL,
    ecosystem TEXT NOT NULL,
    package_name TEXT NOT NULL,
    package_version TEXT NOT NULL,
    registry_url TEXT NOT NULL DEFAULT '',
    score INTEGER NULL CHECK (score BETWEEN 0 AND 100),
    risk_band VARCHAR(40) NOT NULL,
    review_priority VARCHAR(2) NOT NULL CHECK (review_priority IN ('P0','P1','P2','P3','P4')),
    provisional BOOLEAN NOT NULL DEFAULT FALSE,
    evidence_status VARCHAR(40) NOT NULL,
    priority_rank INTEGER NOT NULL CHECK (priority_rank > 0),
    payload_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (scan_id, assessment_id)
);
CREATE INDEX idx_scan_package_risks_priority ON scan_package_risks(scan_id, priority_rank);
