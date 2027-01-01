-- Down: drop the pairing limit and transport columns.

SET LOCAL lock_timeout = '5s';

ALTER TABLE edge_links
    DROP CONSTRAINT IF EXISTS chk_edge_links_transport,
    DROP COLUMN IF EXISTS transport,
    DROP COLUMN IF EXISTS approve_failures;
