-- M1 Phase 3 additive migration. Never modifies existing DEPSCOPE tables.
-- Confirm original "projects" ownership schema before using authorization adapter.
CREATE TABLE IF NOT EXISTS m1_p3_scans (
 scan_id UUID PRIMARY KEY,
 project_id UUID NOT NULL,
 owner_id UUID NOT NULL,
 commit_sha TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL CHECK(status IN ('queued','running','completed','partial','failed')),
 coverage TEXT NOT NULL CHECK(coverage IN ('complete','partial','unavailable')),
 notice TEXT NOT NULL DEFAULT '',
 started_at TIMESTAMPTZ NOT NULL,
 finished_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS m1_p3_scans_owner ON m1_p3_scans(owner_id,project_id,started_at DESC);
CREATE TABLE IF NOT EXISTS m1_p3_tasks (
 scan_id UUID NOT NULL REFERENCES m1_p3_scans(scan_id) ON DELETE CASCADE,
 scanner_type TEXT NOT NULL,
 status TEXT NOT NULL,
 finding_count INTEGER NOT NULL DEFAULT 0,
 component_count INTEGER NOT NULL DEFAULT 0,
 error_code TEXT NOT NULL DEFAULT '',
 PRIMARY KEY(scan_id,scanner_type)
);
CREATE TABLE IF NOT EXISTS m1_p3_findings (
 scan_id UUID NOT NULL REFERENCES m1_p3_scans(scan_id) ON DELETE CASCADE,
 finding_id UUID NOT NULL,
 scanner_type TEXT NOT NULL,
 finding_type TEXT NOT NULL,
 severity TEXT NOT NULL,
 title TEXT NOT NULL,
 advisory_id TEXT NOT NULL DEFAULT '',
 package_name TEXT NOT NULL DEFAULT '',
 package_version TEXT NOT NULL DEFAULT '',
 safe_location TEXT NOT NULL DEFAULT '',
 remediation TEXT NOT NULL DEFAULT '',
 PRIMARY KEY(scan_id,finding_id)
);
CREATE INDEX IF NOT EXISTS m1_p3_findings_scan_severity ON m1_p3_findings(scan_id,severity);
CREATE TABLE IF NOT EXISTS m1_p3_components (
 scan_id UUID NOT NULL REFERENCES m1_p3_scans(scan_id) ON DELETE CASCADE,
 name TEXT NOT NULL,
 version TEXT NOT NULL DEFAULT '',
 purl TEXT NOT NULL DEFAULT '',
 ecosystem TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS m1_p3_components_scan ON m1_p3_components(scan_id);
