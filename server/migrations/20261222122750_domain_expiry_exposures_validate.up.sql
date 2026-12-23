-- Validate chk_exposure_events_type, re-added NOT VALID by
-- domain_expiry_exposures. VALIDATE scans under SHARE UPDATE EXCLUSIVE in its
-- own migration (its own transaction): reads and writes go on meanwhile.
ALTER TABLE exposure_events VALIDATE CONSTRAINT chk_exposure_events_type;
