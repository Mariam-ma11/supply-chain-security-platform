ALTER TABLE scans DROP CONSTRAINT IF EXISTS chk_scans_execution_mode;
ALTER TABLE scans DROP COLUMN IF EXISTS execution_mode;
