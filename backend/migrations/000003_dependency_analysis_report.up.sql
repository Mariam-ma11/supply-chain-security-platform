-- M2.4: retain a complete processed M2.3 report, in the SAME transaction as
-- existing scanner findings / scan task finalization. No raw secrets stored.
CREATE TABLE dependency_analysis_reports (
    scan_id UUID PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
    schema_version VARCHAR(32) NOT NULL CHECK (schema_version = 'm2.3-v1'),
    payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
