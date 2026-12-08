package postgres

// The chunk ledger of the vulnerability feed (RFC-143 §5.4 and §14.3).
// https://github.com/openctemio/openctem/blob/develop/server/docs/rfcs/RFC-143-vulnerability-catalog.md
//
// A snapshot chunk holds every record of its id range [first_id, last_id].
// Once applied, the corpus holds exactly that range as the chunk published
// it, so the next snapshot that lists the same chunk (same digest) skips it:
// no parse and no write. A snapshot chunk that does apply writes only the
// records that changed, and records the keys of its range it no longer
// lists as pending removals. The snapshot's finish step removes those and
// everything outside its chunks, behind the removal guard.
//
// The ledger is trusted only for chunks of a completed bundle, for at most
// LedgerMaxAge, and never across a write that did not go through it: a
// delta drops the ledger rows covering every key it writes, a v1 bundle
// drops them all, and applying a chunk drops the rows it overlaps.
//
// Ids compare byte-wise (COLLATE "C"), as the collector orders them; the
// database collation orders punctuation differently. Public feed data only:
// nothing here is tenant data.

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"sort"

	"github.com/lib/pq"
	"github.com/openctemio/contract/transfer/bundle"

	"github.com/openctemio/openctem/server/pkg/domain/cvecorpus"
)

// ledgerKeyMax sorts after every record id: ids are printable ASCII (CVE
// ids, CPE product keys, "<vuln>#<hex>" range ids).
const ledgerKeyMax = "\x7f"

func validStream(s string) bool {
	return s == cvecorpus.StreamProducts || s == cvecorpus.StreamVulns || s == cvecorpus.StreamRanges
}

// SkipFeedChunk advances the checkpoint to next without applying the chunk
// when the ledger holds it from a completed bundle, applied less than
// LedgerMaxAge ago with the same id range and record count; it marks the
// chunk seen by this snapshot. It reports whether it skipped.
func (r *CVECorpusRepository) SkipFeedChunk(ctx context.Context, ref cvecorpus.ChunkRef, seq uint64, next bundle.State) (bool, error) {
	if seq == 0 || seq != next.InProgress || seq > math.MaxInt64 || next.Applied > math.MaxInt64 {
		return false, fmt.Errorf("chunk sequence %d is not the bundle in progress %d", seq, next.InProgress)
	}
	if !validStream(ref.Stream) {
		return false, fmt.Errorf("chunk stream %q", ref.Stream)
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `
		UPDATE vuln_catalog_chunks SET seen_seq = $3
		WHERE stream = $1 AND chunk_sha = $2 AND applied_seq <= $4
		  AND applied_at > now() - make_interval(secs => $5)
		  AND first_id = $6 AND last_id = $7 AND records = $8`,
		ref.Stream, ref.SHA256, int64(seq), int64(next.Applied), cvecorpus.LedgerMaxAge.Seconds(), //nolint:gosec // both bounded to MaxInt64 above
		ref.FirstID, ref.LastID, ref.Records)
	if err != nil {
		return false, fmt.Errorf("chunk ledger: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	if err := r.feedCheckpoint().AdvanceTx(ctx, tx, next); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit: %w", err)
	}
	return true, nil
}

// recordChunk enters an applied snapshot chunk into the ledger and drops
// the ledger rows of other chunks its id range overlaps (their records
// are no longer what they published).
func recordChunk(ctx context.Context, tx *sql.Tx, ref cvecorpus.ChunkRef, seq int64) error {
	if !validStream(ref.Stream) || ref.FirstID == "" || ref.LastID == "" || ref.FirstID > ref.LastID {
		return fmt.Errorf("chunk ledger: chunk %s of stream %q", ref.SHA256, ref.Stream)
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM vuln_catalog_chunks
		WHERE stream = $1 AND chunk_sha <> $2 AND first_id <= $4 AND last_id >= $3`,
		ref.Stream, ref.SHA256, ref.FirstID, ref.LastID); err != nil {
		return fmt.Errorf("chunk ledger overlap: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO vuln_catalog_chunks (stream, chunk_sha, first_id, last_id, records, applied_seq, seen_seq, applied_at)
		VALUES ($1, $2, $3, $4, $5, $6, $6, now())
		ON CONFLICT (stream, chunk_sha) DO UPDATE SET first_id = EXCLUDED.first_id, last_id = EXCLUDED.last_id,
			records = EXCLUDED.records, applied_seq = EXCLUDED.applied_seq, seen_seq = EXCLUDED.seen_seq, applied_at = now()`,
		ref.Stream, ref.SHA256, ref.FirstID, ref.LastID, ref.Records, seq); err != nil {
		return fmt.Errorf("chunk ledger: %w", err)
	}
	return nil
}

// recordPendingRemovals records the stored keys of a snapshot chunk's id
// range that the chunk does not keep (listed: the keys it wrote or found
// unchanged). They are removed when the snapshot finishes.
func recordPendingRemovals(ctx context.Context, tx *sql.Tx, ref cvecorpus.ChunkRef, listed []string, seq int64) error {
	q, ok := pendingRemovalSQL[ref.Stream]
	if !ok {
		return fmt.Errorf("pending removals: stream %q", ref.Stream)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO vuln_catalog_pending_removals (seq, stream, key)
		SELECT $1, $5, k FROM (`+q+`) AS gone(k)
		ON CONFLICT DO NOTHING`,
		seq, ref.FirstID, ref.LastID, pq.Array(listed), ref.Stream); err != nil {
		return fmt.Errorf("pending removals: %w", err)
	}
	return nil
}

// invalidateLedger drops the ledger rows of stream whose id range holds
// one of keys: a delta changed those records, so the chunk no longer
// describes them. A vulnerability's ranges ("<id>#<hex>") go with it.
func invalidateLedger(ctx context.Context, tx *sql.Tx, stream string, keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM vuln_catalog_chunks l USING unnest($2::text[]) k(id)
		WHERE l.stream = $1 AND (k.id COLLATE "C") BETWEEN l.first_id AND l.last_id`,
		stream, pq.Array(keys)); err != nil {
		return fmt.Errorf("chunk ledger invalidate: %w", err)
	}
	if stream != cvecorpus.StreamVulns {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM vuln_catalog_chunks l USING unnest($1::text[]) k(id)
		WHERE l.stream = 'ranges' AND l.first_id <= ((k.id || '#'::text || $2::text) COLLATE "C")
		  AND l.last_id >= ((k.id || '#'::text) COLLATE "C")`,
		pq.Array(keys), ledgerKeyMax); err != nil {
		return fmt.Errorf("chunk ledger invalidate ranges: %w", err)
	}
	return nil
}

// resetLedger drops the whole ledger (a write outside it, such as a v1
// bundle): the next snapshot applies every chunk.
func resetLedger(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM vuln_catalog_chunks`); err != nil {
		return fmt.Errorf("chunk ledger reset: %w", err)
	}
	return nil
}

// gaps returns the open id intervals of stream outside every chunk the
// snapshot seq listed (applied or skipped), as parallel bound arrays: what
// the snapshot does not hold. No chunk: everything.
func gaps(ctx context.Context, tx *sql.Tx, stream string, seq int64) (lo, hi []string, err error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT first_id, last_id FROM vuln_catalog_chunks WHERE stream = $1 AND seen_seq = $2`, stream, seq)
	if err != nil {
		return nil, nil, fmt.Errorf("chunk ledger gaps: %w", err)
	}
	defer rows.Close()
	type span struct{ first, last string }
	var spans []span
	for rows.Next() {
		var s span
		if err := rows.Scan(&s.first, &s.last); err != nil {
			return nil, nil, fmt.Errorf("chunk ledger gaps: %w", err)
		}
		spans = append(spans, s)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("chunk ledger gaps: %w", err)
	}
	// Byte-wise order, as the manifest (Go string comparison).
	sort.Slice(spans, func(i, j int) bool { return spans[i].first < spans[j].first })
	prev := ""
	for _, s := range spans {
		lo, hi = append(lo, prev), append(hi, s.first)
		prev = s.last
	}
	return append(lo, prev), append(hi, ledgerKeyMax), nil
}
