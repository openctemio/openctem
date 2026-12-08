package postgres

// Chunked vulnerability bundles (docs/architecture/feed-transfer.md): every
// chunk is applied together with the checkpoint in one transaction.
//   - A delta chunk upserts its records stamped with the bundle sequence;
//     finishing the delta removes the older ranges of the CVEs it holds.
//   - A snapshot chunk goes through the chunk ledger (cve_corpus_ledger.go):
//     an unchanged chunk is skipped, a changed one writes only the records
//     whose content changed and records the keys it no longer lists;
//     finishing the snapshot removes those and everything outside its
//     chunks.
// Both finish behind the removal guard, in one transaction with the applied
// sequence. CVEs whose record or ranges changed get a new synced_at, which
// is what the matcher and the event log re-evaluate.
// Platform-wide corpus data: nothing here is tenant data.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"github.com/lib/pq"
	"github.com/openctemio/contract/transfer/bundle"

	"github.com/openctemio/openctem/server/pkg/domain/cvecorpus"
	"github.com/openctemio/openctem/server/pkg/domain/vulnmatch"
)

// FeedCheckpoint returns the checkpoint of the vulnerability feed.
func (r *CVECorpusRepository) FeedCheckpoint() bundle.Checkpoint { return r.feedCheckpoint() }

func (r *CVECorpusRepository) feedCheckpoint() *FeedCheckpoint {
	return &FeedCheckpoint{db: r.db, feed: FeedVulnFeed}
}

// ApplyFeedChunk applies one chunk and advances the checkpoint to next in
// the same transaction (a committed chunk is never applied twice, and two
// runs never both apply one). Records and ranges stored by a newer
// sequence are kept. A range must name a CVE and products the same bundle
// holds (written or kept by its earlier chunks).
func (r *CVECorpusRepository) ApplyFeedChunk(ctx context.Context, c cvecorpus.Chunk, next bundle.State) (cvecorpus.PageResult, error) {
	var res cvecorpus.PageResult
	if c.Sequence == 0 || c.Sequence != next.InProgress || c.Sequence > math.MaxInt64 {
		return res, fmt.Errorf("chunk sequence %d is not the bundle in progress %d", c.Sequence, next.InProgress)
	}
	if c.Snapshot && (!validStream(c.Ref.Stream) || c.Ref.SHA256 == "") {
		return res, fmt.Errorf("snapshot chunk without its manifest entry (stream %q)", c.Ref.Stream)
	}
	seq := int64(c.Sequence)
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return res, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := setLocalStatementTimeout(ctx, tx, timeoutHeavy); err != nil {
		return res, err
	}
	if err := r.feedCheckpoint().AdvanceTx(ctx, tx, next); err != nil {
		return res, err
	}
	if next.NextChunk == 1 {
		// A new bundle: another replica may have folded or re-aliased
		// products since this one cached their ids.
		r.resetProductCache()
	}
	created := map[string]string{}
	listed, err := r.applyChunkRecords(ctx, tx, c, seq, created, &res)
	if err != nil {
		return res, err
	}
	if err := ledgerAfterChunk(ctx, tx, c, listed, seq); err != nil {
		return res, err
	}
	if err := tx.Commit(); err != nil {
		return res, fmt.Errorf("commit: %w", err)
	}
	r.cacheProducts(created)
	return res, nil
}

// applyChunkRecords writes a chunk's records and returns the keys it lists
// (for ranges: the ranges it keeps, so a rejected CVE's stored ranges go).
func (r *CVECorpusRepository) applyChunkRecords(ctx context.Context, tx *sql.Tx, c cvecorpus.Chunk, seq int64,
	created map[string]string, res *cvecorpus.PageResult,
) ([]string, error) {
	listed := make([]string, 0, len(c.Products)+len(c.CVEs)+len(c.Ranges))
	if len(c.Products) > 0 {
		if err := r.upsertFeedProducts(ctx, tx, c.Products, seq, created, c.Snapshot); err != nil {
			return nil, err
		}
		for _, p := range c.Products {
			listed = append(listed, p.Key)
		}
	}
	if len(c.CVEs) > 0 {
		n, err := upsertFeedCVEs(ctx, tx, c.CVEs, seq, c.Snapshot)
		if err != nil {
			return nil, err
		}
		res.Upserted = n
		ids := make([]string, 0, len(c.CVEs))
		for _, cve := range c.CVEs {
			ids = append(ids, cve.ID)
		}
		listed = append(listed, ids...)
		if _, err := fillCatalogStubsFromCorpus(ctx, tx, ids); err != nil {
			return nil, err
		}
	}
	if len(c.Ranges) > 0 {
		n, kept, err := upsertFeedRanges(ctx, tx, c.Ranges, seq, c.Snapshot)
		if err != nil {
			return nil, err
		}
		res.RangesWritten = n
		listed = append(listed, kept...)
	}
	return listed, nil
}

// pendingRemovalSQL selects, per stream, the stored keys inside a chunk's
// id range ($2..$3) that the chunk does not list ($4).
var pendingRemovalSQL = map[string]string{
	cvecorpus.StreamProducts: `SELECT p.product_key FROM cve_feed_products p
		WHERE (p.product_key COLLATE "C") BETWEEN $2 AND $3
		  AND NOT EXISTS (SELECT 1 FROM unnest($4::text[]) k(id) WHERE k.id = p.product_key)`,
	cvecorpus.StreamVulns: `SELECT c.cve_id FROM cve_records c
		WHERE (c.cve_id COLLATE "C") BETWEEN $2 AND $3 AND c.status <> 'Withdrawn'
		  AND NOT EXISTS (SELECT 1 FROM unnest($4::text[]) k(id) WHERE k.id = c.cve_id)`,
	cvecorpus.StreamRanges: `SELECT a.range_key FROM vulnerability_affected a
		WHERE a.range_key IS NOT NULL AND (a.range_key COLLATE "C") BETWEEN $2 AND $3
		  AND NOT EXISTS (SELECT 1 FROM unnest($4::text[]) k(id) WHERE k.id = a.range_key)`,
}

// ledgerAfterChunk keeps the chunk ledger true: a snapshot chunk enters it
// with the keys of its id range it no longer lists; a delta chunk drops the
// ledger rows covering every key it wrote.
func ledgerAfterChunk(ctx context.Context, tx *sql.Tx, c cvecorpus.Chunk, listed []string, seq int64) error {
	if c.Snapshot {
		if err := recordChunk(ctx, tx, c.Ref, seq); err != nil {
			return err
		}
		return recordPendingRemovals(ctx, tx, c.Ref, listed, seq)
	}
	products := make([]string, 0, len(c.Products))
	for _, p := range c.Products {
		products = append(products, p.Key)
	}
	vulns := make([]string, 0, len(c.CVEs))
	for _, cve := range c.CVEs {
		vulns = append(vulns, cve.ID)
	}
	ranges := make([]string, 0, len(c.Ranges))
	for _, kr := range c.Ranges {
		ranges = append(ranges, kr.Key)
	}
	if err := invalidateLedger(ctx, tx, cvecorpus.StreamProducts, products); err != nil {
		return err
	}
	if err := invalidateLedger(ctx, tx, cvecorpus.StreamVulns, vulns); err != nil {
		return err
	}
	return invalidateLedger(ctx, tx, cvecorpus.StreamRanges, ranges)
}

func (r *CVECorpusRepository) cacheProducts(created map[string]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.products)+len(created) > maxProductCache {
		r.products = map[string]string{}
	}
	for k, v := range created {
		r.products[k] = v
	}
}

// upsertFeedProducts resolves each listed product to a global catalog
// product and records the bundle key → product mapping for the ranges. A
// snapshot writes only new or re-pointed keys (filtered before the upsert:
// a WHERE on DO UPDATE still locks and logs every conflicting row); a delta
// stamps every key it lists with its sequence.
func (r *CVECorpusRepository) upsertFeedProducts(ctx context.Context, tx *sql.Tx, products []cvecorpus.Product, seq int64,
	created map[string]string, snapshot bool,
) error {
	if len(products) == 0 {
		return nil
	}
	keys := make([]string, 0, len(products))
	ids := make([]string, 0, len(products))
	for _, p := range products {
		id, err := r.globalProduct(ctx, tx, p.CPE, created)
		if err != nil {
			return err
		}
		keys, ids = append(keys, p.Key), append(ids, id)
	}
	only := ""
	if snapshot {
		only = `LEFT JOIN cve_feed_products c ON c.product_key = t.k
			WHERE c.product_key IS NULL OR (c.product_id <> t.p AND c.feed_sequence <= $3)`
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO cve_feed_products (product_key, product_id, feed_sequence)
		SELECT t.k, t.p, $3 FROM unnest($1::text[], $2::uuid[]) AS t(k, p) `+only+`
		ON CONFLICT (product_key) DO UPDATE SET product_id = EXCLUDED.product_id, feed_sequence = EXCLUDED.feed_sequence
		WHERE cve_feed_products.feed_sequence <= EXCLUDED.feed_sequence`,
		pq.Array(keys), pq.Array(ids), seq); err != nil {
		return fmt.Errorf("bundle products: %w", err)
	}
	return nil
}

// feedCVERow is one CVE record of a chunk, as the batch upsert reads it.
type feedCVERow struct {
	ID           string     `json:"cve_id"`
	Status       string     `json:"status"`
	Published    *time.Time `json:"published_at"`
	LastModified *time.Time `json:"last_modified_at"`
	Description  string     `json:"description"`
	Score        *float64   `json:"cvss_score"`
	Version      string     `json:"cvss_version"`
	Vector       string     `json:"cvss_vector"`
	Severity     string     `json:"severity"`
	CWEs         []string   `json:"cwes"`
}

// cveContent lists the content columns of a CVE record of the alias a;
// synced_at moves only when one of them changes.
func cveContent(a string) string {
	return fmt.Sprintf(`(%[1]s.status, %[1]s.published_at, %[1]s.last_modified_at, %[1]s.description,
		%[1]s.cvss_score, %[1]s.cvss_version, %[1]s.cvss_vector, %[1]s.severity, %[1]s.cwes)`, a)
}

// upsertFeedCVEs writes a chunk's records in one statement, never over a
// record a newer sequence stored. A snapshot writes only records that are
// new or whose content changed; a delta stamps every record it holds with
// its sequence (its finish step replaces those CVEs' ranges). synced_at
// moves only when the content changed. It returns how many rows it wrote.
func upsertFeedCVEs(ctx context.Context, tx *sql.Tx, cves []cvecorpus.CVE, seq int64, snapshot bool) (int, error) {
	rows := make([]feedCVERow, 0, len(cves))
	for _, c := range cves {
		cwes := c.CWEs
		if cwes == nil {
			cwes = []string{}
		}
		rows = append(rows, feedCVERow{ID: c.ID, Status: c.Status, Published: c.Published, LastModified: c.LastModified,
			Description: c.Description, Score: c.CVSSScore, Version: c.CVSSVersion, Vector: c.CVSSVector, Severity: c.Severity, CWEs: cwes})
	}
	payload, err := json.Marshal(rows)
	if err != nil {
		return 0, fmt.Errorf("cve records: %w", err)
	}
	filter := "WHERE c.cve_id IS NULL OR c.feed_sequence <= $2"
	if snapshot {
		filter = "WHERE c.cve_id IS NULL OR (c.feed_sequence <= $2 AND " + cveContent("c") + " IS DISTINCT FROM " + cveContent("s") + ")"
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO cve_records (cve_id, status, published_at, last_modified_at, description,
			cvss_score, cvss_version, cvss_vector, severity, cwes, feed_sequence, synced_at)
		SELECT s.cve_id, s.status, s.published_at, s.last_modified_at, s.description,
			s.cvss_score, s.cvss_version, s.cvss_vector, s.severity, s.cwes, $2, now()
		FROM (SELECT j.cve_id, j.status, j.published_at, j.last_modified_at, j.description,
				j.cvss_score::numeric(3,1) AS cvss_score, NULLIF(j.cvss_version, '') AS cvss_version,
				NULLIF(j.cvss_vector, '') AS cvss_vector, NULLIF(j.severity, '') AS severity, j.cwes
			FROM jsonb_to_recordset($1::jsonb) AS j(cve_id text, status text, published_at timestamptz,
				last_modified_at timestamptz, description text, cvss_score numeric, cvss_version text,
				cvss_vector text, severity text, cwes text[])) s
		LEFT JOIN cve_records c ON c.cve_id = s.cve_id
		`+filter+`
		ON CONFLICT (cve_id) DO UPDATE SET
			status = EXCLUDED.status, published_at = EXCLUDED.published_at,
			last_modified_at = EXCLUDED.last_modified_at, description = EXCLUDED.description,
			cvss_score = EXCLUDED.cvss_score, cvss_version = EXCLUDED.cvss_version,
			cvss_vector = EXCLUDED.cvss_vector, severity = EXCLUDED.severity, cwes = EXCLUDED.cwes,
			feed_sequence = EXCLUDED.feed_sequence,
			synced_at = CASE WHEN `+cveContent("cve_records")+` IS DISTINCT FROM `+cveContent("EXCLUDED")+`
				THEN now() ELSE cve_records.synced_at END
		WHERE cve_records.feed_sequence <= EXCLUDED.feed_sequence`,
		string(payload), seq)
	if err != nil {
		return 0, fmt.Errorf("cve records: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// feedRangeRows are the column arrays of a ranges upsert.
type feedRangeRows struct {
	keys, cves, products, schemes, editions, targets, sources []string
	conditions, exact, starts, ends                           []sql.NullString
	startIncl, endIncl                                        []bool
}

func (rows *feedRangeRows) add(kr cvecorpus.KeyedRange, cve, product string, cond sql.NullString) {
	rg := kr.Range.Range
	scheme := string(rg.Scheme)
	if scheme == "" {
		scheme = string(vulnmatch.SchemeGeneric)
	}
	src := kr.Range.Source
	if src == "" {
		src = "nvd"
	}
	rows.keys, rows.cves, rows.products = append(rows.keys, kr.Key), append(rows.cves, cve), append(rows.products, product)
	rows.conditions, rows.schemes = append(rows.conditions, cond), append(rows.schemes, scheme)
	rows.exact, rows.starts, rows.ends = append(rows.exact, nullStr(rg.Exact)), append(rows.starts, nullStr(rg.Start)), append(rows.ends, nullStr(rg.End))
	rows.startIncl, rows.endIncl = append(rows.startIncl, rg.StartIncl), append(rows.endIncl, rg.EndIncl)
	rows.editions, rows.targets, rows.sources = append(rows.editions, rg.Edition), append(rows.targets, rg.Target), append(rows.sources, src)
}

// upsertFeedRanges writes a chunk's ranges keyed by their record id. Each
// must name a CVE record and products of this bundle; ranges of a
// rejected CVE are not kept. A CVE that gains a range (or whose range now
// resolves to another product) gets a new synced_at. A range id is a digest
// of its content, so a stored range differs only by the products its keys
// resolve to: a snapshot writes only new or re-pointed ranges; a delta
// stamps every range it holds with its sequence. It returns how many rows
// it wrote and the ids of the ranges it keeps.
//
//nolint:cyclop // one refusal per rule
func upsertFeedRanges(ctx context.Context, tx *sql.Tx, ranges []cvecorpus.KeyedRange, seq int64, snapshot bool) (int, []string, error) {
	if len(ranges) == 0 {
		return 0, nil, nil
	}
	cveIDs, keys := map[string]bool{}, map[string]bool{}
	for _, kr := range ranges {
		cveIDs[kr.Range.Range.VulnID] = true
		keys[kr.ProductKey] = true
		if kr.ConditionKey != "" {
			keys[kr.ConditionKey] = true
		}
	}
	rejected, err := bundleCVEs(ctx, tx, setKeys(cveIDs), seq, snapshot)
	if err != nil {
		return 0, nil, err
	}
	products, err := bundleProducts(ctx, tx, setKeys(keys), seq, snapshot)
	if err != nil {
		return 0, nil, err
	}
	var rows feedRangeRows
	for _, kr := range ranges {
		vid := kr.Range.Range.VulnID
		rej, ok := rejected[vid]
		if !ok {
			return 0, nil, fmt.Errorf("range of %s, which is not in the bundle", vid)
		}
		pid, ok := products[kr.ProductKey]
		if !ok {
			return 0, nil, fmt.Errorf("range of %s: product %s is not in the bundle", vid, kr.ProductKey)
		}
		var cond sql.NullString
		if kr.ConditionKey != "" {
			cid, ok := products[kr.ConditionKey]
			if !ok {
				return 0, nil, fmt.Errorf("range of %s: condition %s is not in the bundle", vid, kr.ConditionKey)
			}
			cond = sql.NullString{String: cid, Valid: true}
		}
		if rej {
			continue
		}
		rows.add(kr, vid, pid, cond)
	}
	if len(rows.keys) == 0 {
		return 0, nil, nil
	}
	only := ""
	if snapshot {
		only = `WHERE old.range_key IS NULL OR old.product_id <> t.p OR old.condition_product_id IS DISTINCT FROM t.c`
	}
	var written, changed int
	err = tx.QueryRowContext(ctx, `
		WITH t AS (
			SELECT * FROM unnest($1::text[], $2::text[], $3::uuid[], $4::uuid[], $5::text[], $6::text[], $7::text[],
				$8::bool[], $9::text[], $10::bool[], $11::text[], $12::text[], $13::text[])
				AS t(k, cve, p, c, s, e, vs, vsi, ve, vei, ed, tg, src)
		), old AS (
			SELECT a.range_key, a.product_id, a.condition_product_id
			FROM vulnerability_affected a JOIN t ON (a.range_key COLLATE "C") = t.k
		), up AS (
			INSERT INTO vulnerability_affected (range_key, feed_sequence, cve_id, product_id, condition_product_id, scheme,
				exact_version, v_start, v_start_incl, v_end, v_end_incl, edition, target, source)
			SELECT t.k, $14, t.cve, t.p, t.c, t.s, t.e, t.vs, t.vsi, t.ve, t.vei, t.ed, t.tg, t.src
			FROM t LEFT JOIN old ON (old.range_key COLLATE "C") = t.k `+only+`
			ON CONFLICT (range_key) WHERE range_key IS NOT NULL DO UPDATE SET
				feed_sequence = EXCLUDED.feed_sequence, product_id = EXCLUDED.product_id,
				condition_product_id = EXCLUDED.condition_product_id
			WHERE vulnerability_affected.feed_sequence <= EXCLUDED.feed_sequence
			RETURNING range_key, cve_id, product_id, condition_product_id
		), ch AS (
			SELECT DISTINCT up.cve_id FROM up LEFT JOIN old ON (old.range_key COLLATE "C") = up.range_key
			WHERE old.range_key IS NULL OR old.product_id <> up.product_id
			   OR old.condition_product_id IS DISTINCT FROM up.condition_product_id
		), touched AS (
			UPDATE cve_records SET synced_at = now() WHERE cve_id IN (SELECT cve_id FROM ch) RETURNING 1
		)
		SELECT (SELECT count(*) FROM up), (SELECT count(*) FROM touched)`,
		pq.Array(rows.keys), pq.Array(rows.cves), pq.Array(rows.products), pq.Array(rows.conditions), pq.Array(rows.schemes),
		pq.Array(rows.exact), pq.Array(rows.starts), pq.Array(rows.startIncl), pq.Array(rows.ends), pq.Array(rows.endIncl),
		pq.Array(rows.editions), pq.Array(rows.targets), pq.Array(rows.sources), seq).Scan(&written, &changed)
	if err != nil {
		return 0, nil, fmt.Errorf("bundle ranges: %w", err)
	}
	return written, rows.keys, nil
}

func setKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// inSnapshotSQL holds when the key (column %[2]s of stream %[1]s) is one
// the snapshot $2 lists: inside one of its chunks, applied or skipped, and
// not a key that chunk no longer lists.
const inSnapshotSQL = `EXISTS (SELECT 1 FROM vuln_catalog_chunks l WHERE l.stream = '%[1]s' AND l.seen_seq = $2
		AND (%[2]s COLLATE "C") BETWEEN l.first_id AND l.last_id)
	AND NOT EXISTS (SELECT 1 FROM vuln_catalog_pending_removals p WHERE p.seq = $2 AND p.stream = '%[1]s'
		AND p.key = (%[2]s COLLATE "C"))`

// bundleCVEs maps each CVE this bundle holds to whether it is rejected: a
// delta's CVEs carry its sequence; a snapshot's are the CVEs of its chunks.
func bundleCVEs(ctx context.Context, tx *sql.Tx, ids []string, seq int64, snapshot bool) (map[string]bool, error) {
	cond := "feed_sequence = $2"
	if snapshot {
		cond = fmt.Sprintf(inSnapshotSQL, cvecorpus.StreamVulns, "cve_records.cve_id")
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT cve_id, lower(status) = 'rejected' FROM cve_records WHERE cve_id = ANY($1) AND `+cond,
		pq.Array(ids), seq)
	if err != nil {
		return nil, fmt.Errorf("bundle cves: %w", err)
	}
	defer rows.Close()
	out := make(map[string]bool, len(ids))
	for rows.Next() {
		var id string
		var rej bool
		if err := rows.Scan(&id, &rej); err != nil {
			return nil, fmt.Errorf("bundle cves: %w", err)
		}
		out[id] = rej
	}
	return out, rows.Err()
}

// bundleProducts maps each product key this bundle listed to its global
// catalog product.
func bundleProducts(ctx context.Context, tx *sql.Tx, keys []string, seq int64, snapshot bool) (map[string]string, error) {
	cond := "feed_sequence = $2"
	if snapshot {
		cond = fmt.Sprintf(inSnapshotSQL, cvecorpus.StreamProducts, "cve_feed_products.product_key")
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT product_key, product_id FROM cve_feed_products WHERE product_key = ANY($1) AND `+cond,
		pq.Array(keys), seq)
	if err != nil {
		return nil, fmt.Errorf("bundle products: %w", err)
	}
	defer rows.Close()
	out := make(map[string]string, len(keys))
	for rows.Next() {
		var k, id string
		if err := rows.Scan(&k, &id); err != nil {
			return nil, fmt.Errorf("bundle products: %w", err)
		}
		out[k] = id
	}
	return out, rows.Err()
}

// FinishFeedBundle finishes a chunked bundle in one transaction with the
// applied sequence: it removes what the bundle replaced (a snapshot: every
// range, CVE and product key it does not hold, the CVEs withdrawn; a delta:
// the older ranges of the CVEs it holds), refusing when that would leave
// more ranges removed from non-rejected CVEs without any range than the
// guard allows. CVEs that lost a range or were withdrawn get a new
// synced_at. A sequence not newer than the applied one is refused.
func (r *CVECorpusRepository) FinishFeedBundle(ctx context.Context, f cvecorpus.Finish, done bundle.State) (cvecorpus.FinishResult, error) {
	var res cvecorpus.FinishResult
	if f.Sequence == 0 || f.Sequence != done.Applied || f.Sequence > math.MaxInt64 {
		return res, fmt.Errorf("finish sequence %d does not match the checkpoint %d", f.Sequence, done.Applied)
	}
	seq := int64(f.Sequence)
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return res, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := setLocalStatementTimeout(ctx, tx, timeoutHeavy); err != nil {
		return res, err
	}
	if err := r.feedCheckpoint().CompleteTx(ctx, tx, done); err != nil {
		return res, err
	}
	if f.Snapshot {
		res, err = finishSnapshot(ctx, tx, f, seq)
	} else {
		res, err = finishDelta(ctx, tx, f, seq)
	}
	if err != nil {
		return res, err
	}
	if err := tx.Commit(); err != nil {
		return res, fmt.Errorf("commit: %w", err)
	}
	return res, nil
}

// removalLimit is the removal guard's limit for total stored ranges.
func removalLimit(f cvecorpus.Finish, total int) int {
	return max(int(float64(total)*f.MaxEmptiedShare), f.MinEmptiedLimit)
}

// finishDelta removes the ranges of an older sequence of the CVEs the
// delta wrote. Two constant conditions rather than one with a boolean
// parameter: behind "$2 OR ..." the planner cannot drive a delta from the
// bundle's CVEs and reads the whole range table.
func finishDelta(ctx context.Context, tx *sql.Tx, f cvecorpus.Finish, seq int64) (cvecorpus.FinishResult, error) {
	var res cvecorpus.FinishResult
	const stale = `a.feed_sequence < $1 AND a.cve_id IN (SELECT cve_id FROM cve_records WHERE feed_sequence = $1)`
	var total, emptied int
	if err := tx.QueryRowContext(ctx, `
		SELECT (SELECT count(*) FROM vulnerability_affected),
		       (SELECT count(*) FROM vulnerability_affected a JOIN cve_records rec ON rec.cve_id = a.cve_id
		        WHERE `+stale+` AND lower(rec.status) <> 'rejected'
		          AND NOT EXISTS (SELECT 1 FROM vulnerability_affected f WHERE f.cve_id = a.cve_id AND f.feed_sequence = $1))`,
		seq).Scan(&total, &emptied); err != nil {
		return res, fmt.Errorf("count removed ranges: %w", err)
	}
	if limit := removalLimit(f, total); emptied > limit {
		return res, fmt.Errorf("%w: %d ranges, over the limit of %d", cvecorpus.ErrRemovalLimit, emptied, limit)
	}
	if err := tx.QueryRowContext(ctx, `
		WITH d AS (
			DELETE FROM vulnerability_affected a WHERE `+stale+` RETURNING a.cve_id
		), ch AS (
			UPDATE cve_records SET synced_at = now() WHERE cve_id IN (SELECT cve_id FROM d) RETURNING 1
		) SELECT (SELECT count(*) FROM d), (SELECT count(*) FROM ch)`,
		seq).Scan(&res.RangesRemoved, &res.Changed); err != nil {
		return res, fmt.Errorf("remove replaced ranges: %w", err)
	}
	return res, nil
}

// finishSnapshot removes what the snapshot does not hold: the keys its
// applied chunks no longer list (pending removals) and every key outside
// its chunks (the gaps of the ledger), behind the removal guard; then it
// drops the ledger rows of chunks the snapshot did not list.
func finishSnapshot(ctx context.Context, tx *sql.Tx, f cvecorpus.Finish, seq int64) (cvecorpus.FinishResult, error) {
	var res cvecorpus.FinishResult
	var listed int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM vuln_catalog_chunks WHERE seen_seq = $1`, seq).Scan(&listed); err != nil {
		return res, fmt.Errorf("chunk ledger: %w", err)
	}
	if listed != f.Chunks {
		return res, fmt.Errorf("%w: %d of %d chunks", cvecorpus.ErrLedgerIncomplete, listed, f.Chunks)
	}
	var lo, hi [3][]string
	for i, stream := range []string{cvecorpus.StreamProducts, cvecorpus.StreamVulns, cvecorpus.StreamRanges} {
		var err error
		if lo[i], hi[i], err = gaps(ctx, tx, stream, seq); err != nil {
			return res, err
		}
	}
	// sqlgate:optional — vuln_stale_ranges is a TEMP table of this
	// transaction, absent from a schema built from migrations.
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE vuln_stale_ranges (id BIGINT PRIMARY KEY, cve_id TEXT NOT NULL) ON COMMIT DROP`); err != nil {
		return res, fmt.Errorf("snapshot stale ranges: %w", err)
	}
	// sqlgate:optional — same TEMP table as above.
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO vuln_stale_ranges (id, cve_id)
		SELECT a.id, a.cve_id FROM vulnerability_affected a
		JOIN vuln_catalog_pending_removals p ON p.seq = $1 AND p.stream = 'ranges' AND (a.range_key COLLATE "C") = p.key
		UNION
		SELECT a.id, a.cve_id FROM vulnerability_affected a
		JOIN unnest($2::text[], $3::text[]) AS g(lo, hi)
		  ON (a.range_key COLLATE "C") > g.lo AND (a.range_key COLLATE "C") < g.hi
		WHERE a.range_key IS NOT NULL`, seq, pq.Array(lo[2]), pq.Array(hi[2])); err != nil {
		return res, fmt.Errorf("snapshot stale ranges: %w", err)
	}
	// sqlgate:optional — same TEMP table as above.
	if _, err := tx.ExecContext(ctx, `ANALYZE vuln_stale_ranges`); err != nil {
		return res, fmt.Errorf("snapshot stale ranges: %w", err)
	}
	var total, emptied int
	// sqlgate:optional — same TEMP table as above.
	if err := tx.QueryRowContext(ctx, `
		SELECT (SELECT count(*) FROM vulnerability_affected),
		       (SELECT count(*) FROM vuln_stale_ranges s JOIN cve_records rec ON rec.cve_id = s.cve_id
		        WHERE lower(rec.status) <> 'rejected'
		          AND NOT EXISTS (SELECT 1 FROM vulnerability_affected k WHERE k.cve_id = s.cve_id
		                          AND NOT EXISTS (SELECT 1 FROM vuln_stale_ranges x WHERE x.id = k.id)))`).Scan(&total, &emptied); err != nil {
		return res, fmt.Errorf("count removed ranges: %w", err)
	}
	if limit := removalLimit(f, total); emptied > limit {
		return res, fmt.Errorf("%w: %d ranges, over the limit of %d", cvecorpus.ErrRemovalLimit, emptied, limit)
	}
	if err := tx.QueryRowContext(ctx, `
		WITH gone AS (
			SELECT c.cve_id FROM cve_records c
			JOIN vuln_catalog_pending_removals p ON p.seq = $1 AND p.stream = 'vulns' AND (c.cve_id COLLATE "C") = p.key
			UNION
			SELECT c.cve_id FROM cve_records c
			JOIN unnest($2::text[], $3::text[]) AS g(lo, hi) ON (c.cve_id COLLATE "C") > g.lo AND (c.cve_id COLLATE "C") < g.hi
		), w AS (
			UPDATE cve_records SET status = 'Withdrawn', synced_at = now()
			WHERE cve_id IN (SELECT cve_id FROM gone) AND status <> 'Withdrawn' RETURNING 1
		) SELECT count(*) FROM w`, seq, pq.Array(lo[1]), pq.Array(hi[1])).Scan(&res.Withdrawn); err != nil {
		return res, fmt.Errorf("withdraw cves: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM cve_feed_products c USING (
			SELECT p.key FROM vuln_catalog_pending_removals p WHERE p.seq = $1 AND p.stream = 'products'
			UNION
			SELECT f.product_key FROM cve_feed_products f
			JOIN unnest($2::text[], $3::text[]) AS g(lo, hi)
			  ON (f.product_key COLLATE "C") > g.lo AND (f.product_key COLLATE "C") < g.hi
		) gone(key) WHERE (c.product_key COLLATE "C") = gone.key`, seq, pq.Array(lo[0]), pq.Array(hi[0])); err != nil {
		return res, fmt.Errorf("prune bundle products: %w", err)
	}
	// sqlgate:optional — same TEMP table as above.
	if err := tx.QueryRowContext(ctx, `
		WITH d AS (
			DELETE FROM vulnerability_affected a USING vuln_stale_ranges s WHERE a.id = s.id RETURNING a.cve_id
		), ch AS (
			UPDATE cve_records SET synced_at = now() WHERE cve_id IN (SELECT cve_id FROM d) RETURNING 1
		) SELECT (SELECT count(*) FROM d), (SELECT count(*) FROM ch)`).Scan(&res.RangesRemoved, &res.Changed); err != nil {
		return res, fmt.Errorf("remove replaced ranges: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM vuln_catalog_chunks WHERE seen_seq < $1`, seq); err != nil {
		return res, fmt.Errorf("chunk ledger: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM vuln_catalog_pending_removals WHERE seq <= $1`, seq); err != nil {
		return res, fmt.Errorf("chunk ledger: %w", err)
	}
	return res, nil
}
