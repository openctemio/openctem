-- Findings list filter seen_from_outside: the findings a source reported from the internet (docs/architecture/finding-sightings.md).
-- There is no such index for the inside: nothing filters on it, and its time moves with every report.
--
-- Live impact: built CONCURRENTLY (no write lock on finding_sightings); the only statement in this file
-- because CONCURRENTLY cannot run inside a transaction.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_finding_sightings_outside ON finding_sightings (tenant_id, finding_id) WHERE outside_seen_at IS NOT NULL;
