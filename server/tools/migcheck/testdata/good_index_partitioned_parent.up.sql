CREATE INDEX IF NOT EXISTS idx_events_at ON ONLY audit_events (created_at);
ALTER TABLE assets ADD CONSTRAINT uq_assets_name UNIQUE USING INDEX uq_assets_name_idx;
