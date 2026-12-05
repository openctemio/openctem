-- Validates chk_finding_source_records_stale_reason, added NOT VALID by
-- edge_links (SHARE UPDATE EXCLUSIVE: reads and writes go on).
ALTER TABLE finding_source_records VALIDATE CONSTRAINT chk_finding_source_records_stale_reason;
