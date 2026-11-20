-- M1.4 records mock execution explicitly, so completed mock scans are not
-- misrepresented as real vulnerability scans.
ALTER TABLE scans ADD COLUMN execution_mode VARCHAR(8) NOT NULL DEFAULT 'none';
ALTER TABLE scans ADD CONSTRAINT chk_scans_execution_mode
    CHECK (execution_mode IN ('none', 'mock', 'real'));
