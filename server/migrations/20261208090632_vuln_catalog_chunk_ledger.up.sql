-- The chunk ledger of the vulnerability feed (RFC-143 §5.4 and §14.3):
-- which chunks of a signed snapshot the corpus already holds, so the next
-- snapshot skips them, and the keys a snapshot chunk no longer lists, which
-- its finish step removes behind the removal guard.
-- https://github.com/openctemio/openctem/blob/develop/server/docs/rfcs/RFC-143-vulnerability-catalog.md
--
-- Public feed bookkeeping: no tenant column. Ids compare byte-wise
-- (COLLATE "C"), as the collector orders them.
--
-- Live impact: two new, empty tables; a vulnerability snapshot left in
-- progress by the previous importer restarts from its first chunk (its
-- applied chunks are not in the ledger). Deltas in progress are kept.
CREATE TABLE vuln_catalog_chunks (
    stream      TEXT NOT NULL CHECK (stream IN ('products', 'vulns', 'ranges')),
    chunk_sha   TEXT NOT NULL CHECK (chunk_sha ~ '^[0-9a-f]{64}$'),
    first_id    TEXT COLLATE "C" NOT NULL CHECK (length(first_id) BETWEEN 1 AND 512),
    last_id     TEXT COLLATE "C" NOT NULL CHECK (length(last_id) BETWEEN 1 AND 512),
    records     INTEGER NOT NULL CHECK (records >= 0),
    applied_seq BIGINT NOT NULL CHECK (applied_seq > 0),
    seen_seq    BIGINT NOT NULL CHECK (seen_seq >= applied_seq),
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (stream, chunk_sha),
    CHECK (first_id <= last_id)
);
CREATE INDEX idx_vuln_catalog_chunks_range ON vuln_catalog_chunks (stream, first_id);
COMMENT ON TABLE vuln_catalog_chunks IS
    'Chunk ledger of the vulnerability feed: chunks of a snapshot whose records the corpus holds as published (RFC-143). Public bookkeeping, no tenant data.';

CREATE TABLE vuln_catalog_pending_removals (
    seq    BIGINT NOT NULL CHECK (seq > 0),
    stream TEXT NOT NULL CHECK (stream IN ('products', 'vulns', 'ranges')),
    key    TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (seq, stream, key)
);
COMMENT ON TABLE vuln_catalog_pending_removals IS
    'Keys inside an applied snapshot chunk that the chunk no longer lists; the snapshot''s finish step removes them behind the removal guard (RFC-143).';

-- lock-ok(dml): feed_checkpoints holds one row per feed; this touches at most the one vulnfeed row with a snapshot in progress.
UPDATE feed_checkpoints
SET in_progress_sequence = 0, kind = '', manifest_sha256 = '', next_chunk = 0, updated_at = now()
WHERE feed = 'vulnfeed' AND in_progress_sequence <> 0 AND kind = 'snapshot';
