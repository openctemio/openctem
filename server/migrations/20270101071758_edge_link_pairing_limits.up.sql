-- =============================================================================
-- Migration: edge link pairing limits and transport
-- Description: approve_failures counts the wrong checks typed for a pairing;
-- the fifth ends it. transport records how the edge's sealed pages travel
-- (NULL for links added before it was recorded).
-- =============================================================================

SET LOCAL lock_timeout = '5s';

ALTER TABLE edge_links
    ADD COLUMN IF NOT EXISTS approve_failures smallint NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS transport text;

ALTER TABLE edge_links DROP CONSTRAINT IF EXISTS chk_edge_links_transport;
ALTER TABLE edge_links
    ADD CONSTRAINT chk_edge_links_transport
    CHECK (transport IN ('bucket', 'tunnel', 'public', 'folder')) NOT VALID;
