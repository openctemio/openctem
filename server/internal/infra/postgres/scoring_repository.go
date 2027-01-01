package postgres

// Scoring versions and the finding-priority queue
// (docs/architecture/scoring-versions.md). Queue rows are written by
// database triggers (migration scoring_versions) and by EnqueueAssets /
// EnqueueTenant, and claimed by the finding-priority worker.

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/scoring"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// ScoringRepository implements scoring.VersionRepository and
// scoring.PriorityQueue.
type ScoringRepository struct {
	db *DB
}

// NewScoringRepository creates the repository.
func NewScoringRepository(db *DB) *ScoringRepository {
	return &ScoringRepository{db: db}
}

var (
	_ scoring.VersionRepository = (*ScoringRepository)(nil)
	_ scoring.PriorityQueue     = (*ScoringRepository)(nil)
)

// CurrentVersion returns the version this build stamps on a value of the
// tenant (scoring_version bounds it by this build's model version).
func (r *ScoringRepository) CurrentVersion(ctx context.Context, tenantID shared.ID, kind scoring.Kind) (int64, error) {
	var v int64
	err := r.db.QueryRowContext(ctx, `SELECT scoring_version($1, $2, $3)`,
		tenantID.String(), string(kind), scoring.ModelVersion(kind)).Scan(&v)
	if err != nil {
		return 0, fmt.Errorf("scoring version: %w", err)
	}
	return v, nil
}

// RegisterModels records this build's model versions. Concurrent replicas
// are safe: the unique index keeps one row per (kind, model version).
func (r *ScoringRepository) RegisterModels(ctx context.Context) error {
	const q = `
		INSERT INTO scoring_changes (tenant_id, kind, source, model_version, summary)
		VALUES (NULL, $1, 'platform_model', $2, $3)
		ON CONFLICT (kind, model_version) WHERE source = 'platform_model' DO NOTHING`
	for _, k := range scoring.Kinds() {
		if _, err := r.db.ExecContext(ctx, q, string(k), scoring.ModelVersion(k), scoring.ModelSummary(k)); err != nil {
			return fmt.Errorf("register scoring model %s: %w", k, err)
		}
	}
	return nil
}

// EnqueueAssets queues the given assets of the tenant. The join on assets
// keeps another tenant's asset id out of the queue.
func (r *ScoringRepository) EnqueueAssets(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID, reason string) error {
	if len(assetIDs) == 0 {
		return nil
	}
	ids := make([]string, 0, len(assetIDs))
	for _, id := range assetIDs {
		ids = append(ids, id.String())
	}
	const q = `
		INSERT INTO finding_priority_queue (asset_id, tenant_id, reason)
		SELECT a.id, a.tenant_id, $3 FROM assets a
		WHERE a.tenant_id = $1 AND a.id = ANY($2::uuid[]) AND a.deleted_at IS NULL
		ORDER BY a.id
		ON CONFLICT (asset_id) DO UPDATE SET enqueued_at = EXCLUDED.enqueued_at
			WHERE finding_priority_queue.enqueued_at > EXCLUDED.enqueued_at`
	if _, err := r.db.ExecContext(ctx, q, tenantID.String(), pq.Array(ids), reason); err != nil {
		return fmt.Errorf("enqueue finding priority: %w", err)
	}
	return nil
}

// EnqueueTenant queues every asset of the tenant with an open finding.
func (r *ScoringRepository) EnqueueTenant(ctx context.Context, tenantID shared.ID, reason string) error {
	q := `
		INSERT INTO finding_priority_queue (asset_id, tenant_id, reason)
		SELECT DISTINCT f.asset_id, f.tenant_id, $2 FROM findings f
		JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id AND a.deleted_at IS NULL
		WHERE f.tenant_id = $1 AND ` + vulnerability.OpenStatusSQL("f.status") + `
		ORDER BY f.asset_id
		ON CONFLICT (asset_id) DO UPDATE SET enqueued_at = EXCLUDED.enqueued_at
			WHERE finding_priority_queue.enqueued_at > EXCLUDED.enqueued_at`
	if _, err := r.db.ExecContext(ctx, q, tenantID.String(), reason); err != nil {
		return fmt.Errorf("enqueue tenant finding priority: %w", err)
	}
	return nil
}

// beforeModelSQL picks, among findings f, the open ones from before the
// platform model of scoring change c that it has not ranked yet.
var beforeModelSQL = vulnerability.OpenStatusSQL("f.status") + `
	AND NOT f.priority_class_override AND f.created_at < c.created_at
	AND (f.priority_version IS NULL OR f.priority_version < c.id)`

// Claim removes up to limit due rows, oldest first but at most perTenant
// rows of one tenant, so a tenant with a large backlog (a settings change
// over a big inventory) cannot starve the others. SKIP LOCKED keeps two
// replicas from claiming the same asset. A claimed row is deleted: a pass
// that crashes is healed by the reconcile (the findings keep a stale
// version). A scoring change whose last summary is sent is taken off the item
// (Closed on a model): what still moves is announced on its own.
func (r *ScoringRepository) Claim(ctx context.Context, limit, perTenant int) ([]scoring.QueueItem, error) {
	if limit <= 0 {
		return nil, nil
	}
	if perTenant <= 0 || perTenant > limit {
		perTenant = limit
	}
	q := `
		WITH t AS (
			SELECT DISTINCT tenant_id FROM finding_priority_queue WHERE enqueued_at <= now()
		), due AS (
			SELECT p.asset_id FROM t
			CROSS JOIN LATERAL (
				SELECT q.asset_id, q.enqueued_at FROM finding_priority_queue q
				WHERE q.tenant_id = t.tenant_id AND q.enqueued_at <= now()
				ORDER BY q.enqueued_at
				LIMIT $2
				FOR UPDATE SKIP LOCKED
			) p
			ORDER BY p.enqueued_at
			LIMIT $1
		), claimed AS (
			DELETE FROM finding_priority_queue q
			USING due
			WHERE q.asset_id = due.asset_id
			RETURNING q.tenant_id, q.asset_id, q.reason, q.scoring_change_id, q.enqueued_at
		)
		SELECT q.tenant_id, q.asset_id, q.reason,
			CASE WHEN qi.summaries_sent >= $4 THEN NULL ELSE q.scoring_change_id END,
			q.enqueued_at, c.id, c.created_at, COALESCE(ci.summaries_sent >= $4, false),
			(SELECT sc.source FROM scoring_changes sc WHERE sc.id = q.scoring_change_id)
		FROM claimed q
		LEFT JOIN scoring_changes c ON c.kind = 'finding_priority' AND c.source = 'platform_model' AND c.model_version = $3
			AND ((q.reason = '` + scoring.ReasonModelRest + `' AND q.scoring_change_id = c.id)
				OR EXISTS (SELECT 1 FROM findings f WHERE f.tenant_id = q.tenant_id AND f.asset_id = q.asset_id AND ` + beforeModelSQL + `))
		LEFT JOIN scoring_change_impacts qi ON qi.tenant_id = q.tenant_id AND qi.scoring_change_id = q.scoring_change_id
		LEFT JOIN scoring_change_impacts ci ON ci.tenant_id = q.tenant_id AND ci.scoring_change_id = c.id`
	rows, err := r.db.QueryContext(ctx, q, limit, perTenant, scoring.PriorityModelVersion, scoring.MaxSummaries)
	if err != nil {
		return nil, fmt.Errorf("claim finding priority queue: %w", err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]scoring.QueueItem, 0, limit)
	for rows.Next() {
		var (
			tid, aid, reason string
			change           sql.NullInt64
			at               time.Time
			model            sql.NullInt64
			modelAt          sql.NullTime
			closed           bool
			source           sql.NullString
		)
		if err := rows.Scan(&tid, &aid, &reason, &change, &at, &model, &modelAt, &closed, &source); err != nil {
			return nil, fmt.Errorf("scan finding priority queue: %w", err)
		}
		tenantID, err := shared.IDFromString(tid)
		if err != nil {
			continue
		}
		assetID, err := shared.IDFromString(aid)
		if err != nil {
			continue
		}
		it := scoring.QueueItem{TenantID: tenantID, AssetID: assetID, Reason: reason, EnqueuedAt: at, ChangeSource: source.String}
		if change.Valid {
			v := change.Int64
			it.ScoringChangeID = &v
		}
		if model.Valid {
			it.Model = &scoring.ModelChange{ID: model.Int64, At: modelAt.Time, Closed: closed}
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate finding priority queue: %w", err)
	}
	return items, nil
}

// Requeue puts claimed items back. The scoring change stays on the row, so
// the summary of the change waits for the asset and its findings are still
// recomputed without one event each. A row a trigger wrote meanwhile keeps
// its own (newer) change. The join on assets keeps another tenant's asset id,
// and an asset deleted meanwhile, out of the queue.
func (r *ScoringRepository) Requeue(ctx context.Context, tenantID shared.ID, items []scoring.QueueItem) error {
	if len(items) == 0 {
		return nil
	}
	ids := make([]string, len(items))
	reasons := make([]string, len(items))
	changes := make([]sql.NullInt64, len(items))
	places := make([]sql.NullTime, len(items))
	for i, it := range items {
		ids[i], reasons[i] = it.AssetID.String(), it.Reason
		if it.ScoringChangeID != nil {
			changes[i] = sql.NullInt64{Int64: *it.ScoringChangeID, Valid: true}
		}
		places[i] = sql.NullTime{Time: it.EnqueuedAt, Valid: !it.EnqueuedAt.IsZero()}
	}
	const q = `
		INSERT INTO finding_priority_queue AS q (asset_id, tenant_id, reason, scoring_change_id, enqueued_at)
		SELECT a.id, a.tenant_id, i.reason, i.change, LEAST(i.place, now())
		FROM unnest($2::uuid[], $3::text[], $4::bigint[], $5::timestamptz[]) AS i(asset_id, reason, change, place)
		JOIN assets a ON a.id = i.asset_id AND a.tenant_id = $1 AND a.deleted_at IS NULL
		ORDER BY a.id
		ON CONFLICT (asset_id) DO UPDATE SET
			reason = CASE WHEN q.scoring_change_id IS NULL AND EXCLUDED.scoring_change_id IS NOT NULL
				THEN EXCLUDED.reason ELSE q.reason END,
			scoring_change_id = COALESCE(q.scoring_change_id, EXCLUDED.scoring_change_id),
			enqueued_at = LEAST(q.enqueued_at, EXCLUDED.enqueued_at)`
	if _, err := r.db.ExecContext(ctx, q, tenantID.String(), pq.Array(ids), pq.Array(reasons),
		pq.Array(changes), pq.Array(places)); err != nil {
		return fmt.Errorf("requeue finding priority: %w", err)
	}
	return nil
}

// Stats returns the queue depth and the age of the oldest due row.
func (r *ScoringRepository) Stats(ctx context.Context) (scoring.QueueStats, error) {
	const q = `
		SELECT COUNT(*),
		       COALESCE(EXTRACT(EPOCH FROM now() - MIN(enqueued_at) FILTER (WHERE enqueued_at <= now())), 0)
		FROM finding_priority_queue`
	var (
		depth  int64
		oldest float64
	)
	if err := r.db.QueryRowContext(ctx, q).Scan(&depth, &oldest); err != nil {
		return scoring.QueueStats{}, fmt.Errorf("finding priority queue stats: %w", err)
	}
	return scoring.QueueStats{Depth: depth, OldestAge: time.Duration(oldest * float64(time.Second))}, nil
}

// EnqueueReconcile queues, tenant by tenant, every asset with an open
// finding. An asset with a finding whose version is missing or older than
// the tenant's current one is due now; the others are due after delay, so
// event-driven rows go first. A queued asset keeps its row. Manual
// overrides are not stale: the worker never changes them.
func (r *ScoringRepository) EnqueueReconcile(ctx context.Context, delay time.Duration) (int64, error) {
	if delay < 0 {
		delay = 0
	}
	tenants, err := r.tenantIDs(ctx)
	if err != nil {
		return 0, err
	}
	q := `
		WITH cur AS (SELECT scoring_version($1, 'finding_priority', $3) AS v),
		todo AS (
			SELECT f.asset_id,
			       bool_or(NOT f.priority_class_override
			               AND (f.priority_version IS NULL OR f.priority_version < cur.v)) AS stale
			FROM findings f CROSS JOIN cur
			JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id AND a.deleted_at IS NULL
			WHERE f.tenant_id = $1 AND ` + vulnerability.OpenStatusSQL("f.status") + `
			GROUP BY f.asset_id
		), ins AS (
			INSERT INTO finding_priority_queue (asset_id, tenant_id, reason, scoring_change_id, enqueued_at)
			SELECT t.asset_id, $1::uuid,
			       CASE WHEN t.stale THEN '` + scoring.ReasonScoringChange + `' ELSE '` + scoring.ReasonReconcile + `' END,
			       CASE WHEN t.stale AND cur.v > 0 THEN cur.v END,
			       CASE WHEN t.stale THEN now() ELSE now() + make_interval(secs => $2) END
			FROM todo t CROSS JOIN cur
			ORDER BY t.asset_id
			ON CONFLICT (asset_id) DO NOTHING
			RETURNING 1
		)
		SELECT COUNT(*) FROM ins`
	var total int64
	for _, tid := range tenants {
		var n int64
		var err error
		// A batch racing an asset delete (foreign key violation) is retried:
		// its next snapshot no longer sees the asset.
		for attempt := 0; attempt < 3; attempt++ {
			err = queryRowWithTimeout(ctx, r.db.DB, timeoutHeavy, q, []any{tid, delay.Seconds(), scoring.PriorityModelVersion}, &n)
			if !isForeignKeyViolation(err) {
				break
			}
		}
		if err != nil {
			return total, fmt.Errorf("enqueue finding priority reconcile: %w", err)
		}
		total += n
	}
	return total, nil
}

// LockAsset takes the asset's session advisory lock on a connection of its
// own. Without it two servers can recompute one asset at once (an event during
// a pass queues the asset again), and the one that started first writes what it
// computed from the older asset over the newer result.
func (r *ScoringRepository) LockAsset(ctx context.Context, assetID shared.ID) (func(), bool, error) {
	conn, err := r.db.Conn(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("finding priority lock connection: %w", err)
	}
	// A connection that may still hold the lock never goes back to the pool.
	drop := func() {
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		_ = conn.Close()
	}
	key := "finding_priority:" + assetID.String()
	var got bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, key).Scan(&got); err != nil {
		drop()
		return nil, false, fmt.Errorf("lock asset for finding priority: %w", err)
	}
	if !got {
		_ = conn.Close()
		return nil, false, nil
	}
	return func() {
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := conn.ExecContext(uctx, `SELECT pg_advisory_unlock(hashtextextended($1, 0))`, key); err != nil {
			drop()
			return
		}
		_ = conn.Close()
	}, true, nil
}

// AnyRanked tells whether an open finding of the asset has a version from
// from on and below before.
func (r *ScoringRepository) AnyRanked(ctx context.Context, tenantID, assetID shared.ID, from, before int64) (bool, error) {
	var found bool
	err := r.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM findings f
		WHERE f.tenant_id = $1 AND f.asset_id = $2 AND f.priority_version >= $3 AND f.priority_version < $4
		  AND `+vulnerability.OpenStatusSQL("f.status")+`)`,
		tenantID.String(), assetID.String(), from, before).Scan(&found)
	if err != nil {
		return false, fmt.Errorf("ranked findings of an asset: %w", err)
	}
	return found, nil
}

// StampVersion records the version the given open findings of the tenant
// were computed with. Closed findings are skipped: they stay frozen.
func (r *ScoringRepository) StampVersion(ctx context.Context, tenantID shared.ID, findingIDs []shared.ID, version int64) error {
	if len(findingIDs) == 0 {
		return nil
	}
	ids := make([]string, 0, len(findingIDs))
	for _, id := range findingIDs {
		ids = append(ids, id.String())
	}
	// The rows are locked first in the global order of findings rows
	// (finding_lock_order.go), so a stamp never deadlocks with an ingest
	// writing the same findings; the update rechecks the condition.
	stale := `f.tenant_id = $1 AND f.id = ANY($2::uuid[]) AND ` + vulnerability.OpenStatusSQL("f.status") + `
		  AND f.priority_version IS DISTINCT FROM $3`
	q := `
		WITH ` + findingLockCTE("findings f", stale) + `
		UPDATE findings f SET priority_version = $3, priority_scored_at = now()
		FROM locked l
		WHERE f.id = l.locked_id AND ` + stale
	err := retryWriteConflict(ctx, func() error {
		_, execErr := r.db.ExecContext(ctx, q, tenantID.String(), pq.Array(ids), version)
		return execErr
	})
	if err != nil {
		return fmt.Errorf("stamp finding priority version: %w", err)
	}
	return nil
}

// RecordImpact adds a pass's counts to the change's summary row of the
// tenant, and in the same statement the findings it made P0, which the
// summary links to.
func (r *ScoringRepository) RecordImpact(ctx context.Context, tenantID shared.ID, changeID int64, im scoring.ChangeImpact) error {
	const q = `
		WITH p0 AS (
			INSERT INTO scoring_change_p0_findings (tenant_id, scoring_change_id, finding_id)
			SELECT f.tenant_id, c.id, f.id FROM scoring_changes c
			JOIN findings f ON f.tenant_id = $2 AND f.id = ANY($9::uuid[])
			WHERE c.id = $1 AND (c.tenant_id = $2 OR c.tenant_id IS NULL)
			ON CONFLICT DO NOTHING
		)
		INSERT INTO scoring_change_impacts (scoring_change_id, tenant_id, findings_checked, findings_changed,
			findings_raised, raised_to_p0, findings_lowered, deadlines_tightened)
		SELECT c.id, $2, $3, $4, $5, $6, $7, $8 FROM scoring_changes c
		WHERE c.id = $1 AND (c.tenant_id = $2 OR c.tenant_id IS NULL)
		ON CONFLICT (tenant_id, scoring_change_id) DO UPDATE SET
			findings_checked = scoring_change_impacts.findings_checked + EXCLUDED.findings_checked,
			findings_changed = scoring_change_impacts.findings_changed + EXCLUDED.findings_changed,
			findings_raised = scoring_change_impacts.findings_raised + EXCLUDED.findings_raised,
			raised_to_p0 = scoring_change_impacts.raised_to_p0 + EXCLUDED.raised_to_p0,
			findings_lowered = scoring_change_impacts.findings_lowered + EXCLUDED.findings_lowered,
			deadlines_tightened = scoring_change_impacts.deadlines_tightened + EXCLUDED.deadlines_tightened,
			notified_at = CASE WHEN EXCLUDED.findings_changed + EXCLUDED.deadlines_tightened > 0
				THEN NULL ELSE scoring_change_impacts.notified_at END,
			updated_at = now()`
	p0 := make([]string, len(im.P0))
	for i, id := range im.P0 {
		p0[i] = id.String()
	}
	if _, err := r.db.ExecContext(ctx, q, changeID, tenantID.String(), im.Checked, im.Changed,
		im.Raised, im.RaisedToP0, im.Lowered, im.DeadlinesTightened, pq.Array(p0)); err != nil {
		return fmt.Errorf("record scoring change impact: %w", err)
	}
	return nil
}

// ClaimDrainedSummaries sends the summaries whose change has no asset of the
// tenant left in the queue, and marks each notified in the same transaction
// as its send (the outbox insert): a send that fails rolls back to its
// savepoint, leaving the summary unmarked for a later pass, so a failure
// never loses a summary. FOR UPDATE SKIP LOCKED keeps two workers from
// sending the same one. A later pass of the same change (a requeue) that
// moved something re-opens it with its new counts (RecordImpact clears
// notified_at). The summary of a new priority model also waits for findings
// that a worker holds or nothing has queued yet, so there is one; an hour
// after the last count it goes out without the rest. After MaxSummaries the
// change is closed (Claim).
func (r *ScoringRepository) ClaimDrainedSummaries(ctx context.Context, limit int, send scoring.SummarySender) (int, error) {
	if limit <= 0 {
		limit = 50
	}
	q := `
		SELECT i.tenant_id, i.scoring_change_id, c.source, c.summary, i.findings_checked, i.findings_changed,
			i.findings_raised, i.raised_to_p0, i.findings_lowered, i.deadlines_tightened
		FROM scoring_change_impacts i
		JOIN scoring_changes c ON c.id = i.scoring_change_id
		CROSS JOIN LATERAL (SELECT c.source = 'platform_model' AND c.kind = 'finding_priority' AS model) k
		WHERE i.notified_at IS NULL
		  AND ((k.model AND i.updated_at < now() - interval '1 hour') OR (
			NOT EXISTS (
				SELECT 1 FROM finding_priority_queue q
				WHERE q.tenant_id = i.tenant_id AND q.scoring_change_id = i.scoring_change_id)
			AND NOT (k.model AND EXISTS (
				SELECT 1 FROM findings f JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id AND a.deleted_at IS NULL
				WHERE f.tenant_id = i.tenant_id AND ` + beforeModelSQL + `))))
		ORDER BY i.updated_at
		LIMIT $1
		FOR UPDATE OF i SKIP LOCKED`
	marked := 0
	var sendErrs []error
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		due, err := scanDueSummaries(ctx, tx, q, limit)
		if err != nil {
			return err
		}
		for _, s := range due {
			if _, err := tx.ExecContext(ctx, `SAVEPOINT scoring_summary`); err != nil {
				return fmt.Errorf("savepoint scoring change summary: %w", err)
			}
			if send != nil {
				if serr := send(ctx, tx, s); serr != nil {
					if _, err := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT scoring_summary`); err != nil {
						return fmt.Errorf("roll back scoring change summary: %w", err)
					}
					sendErrs = append(sendErrs, fmt.Errorf("tenant %s change %d: %w", s.TenantID, s.ChangeID, serr))
					continue
				}
			}
			if _, err := tx.ExecContext(ctx, `
				UPDATE scoring_change_impacts SET notified_at = now(),
					summaries_sent = summaries_sent + CASE WHEN findings_changed + deadlines_tightened > 0 THEN 1 ELSE 0 END
				WHERE tenant_id = $1 AND scoring_change_id = $2`, s.TenantID.String(), s.ChangeID); err != nil {
				return fmt.Errorf("mark scoring change summary notified: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `RELEASE SAVEPOINT scoring_summary`); err != nil {
				return fmt.Errorf("release scoring change summary: %w", err)
			}
			marked++
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("claim scoring change summaries: %w", err)
	}
	if len(sendErrs) > 0 {
		return marked, fmt.Errorf("send scoring change summaries: %w", errors.Join(sendErrs...))
	}
	return marked, nil
}

// scanDueSummaries reads the locked, drained summaries.
func scanDueSummaries(ctx context.Context, tx *sql.Tx, q string, limit int) ([]scoring.ChangeSummary, error) {
	rows, err := tx.QueryContext(ctx, q, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []scoring.ChangeSummary
	for rows.Next() {
		var (
			s   scoring.ChangeSummary
			tid string
		)
		if err := rows.Scan(&tid, &s.ChangeID, &s.Source, &s.Summary, &s.Checked, &s.Changed,
			&s.Raised, &s.RaisedToP0, &s.Lowered, &s.DeadlinesTightened); err != nil {
			return nil, fmt.Errorf("scan scoring change summary: %w", err)
		}
		id, err := shared.IDFromString(tid)
		if err != nil {
			continue
		}
		s.TenantID = id
		out = append(out, s)
	}
	return out, rows.Err()
}

// EnqueueIntelChanges queues, after a threat-intel refresh, only the assets
// of open findings whose intel moved in a way a model can see: the catalog
// EPSS crossed a threshold the classifier or one of the tenant's active
// priority rules uses (relative to the EPSS stored on the finding), the
// CVE entered or left the KEV catalog, or its CISA SSVC exploitation value
// differs from the one stored on the finding. Never a whole tenant. Each finding's
// own tenant_id goes on its queue row.
func (r *ScoringRepository) EnqueueIntelChanges(ctx context.Context) (int64, error) {
	open := vulnerability.OpenStatusSQL("f.status")
	epss := `
		WITH th AS (
			SELECT NULL::uuid AS tenant_id, v FROM unnest(ARRAY[0.01, 0.1, 0.5]::numeric[]) AS v
			UNION ALL
			SELECT r.tenant_id, (c->>'value')::numeric
			FROM priority_override_rules r, jsonb_array_elements(r.conditions) c
			WHERE r.is_active AND c->>'field' = 'epss_score' AND jsonb_typeof(c->'value') = 'number'
		), moved AS (
			SELECT DISTINCT f.asset_id, f.tenant_id
			FROM findings f
			JOIN epss_scores e ON e.cve_id = f.cve_id
			JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id AND a.deleted_at IS NULL
			WHERE ` + open + `
			  AND COALESCE(f.epss_score, 0) <> e.epss_score
			  AND EXISTS (
				SELECT 1 FROM th
				WHERE (th.tenant_id IS NULL OR th.tenant_id = f.tenant_id)
				  AND LEAST(COALESCE(f.epss_score, 0), e.epss_score) <= th.v
				  AND GREATEST(COALESCE(f.epss_score, 0), e.epss_score) >= th.v)
		)
		INSERT INTO finding_priority_queue (asset_id, tenant_id, reason)
		SELECT asset_id, tenant_id, '` + scoring.ReasonIntel + `' FROM moved
		ORDER BY asset_id
		ON CONFLICT (asset_id) DO UPDATE SET enqueued_at = EXCLUDED.enqueued_at
			WHERE finding_priority_queue.enqueued_at > EXCLUDED.enqueued_at`
	kev := `
		INSERT INTO finding_priority_queue (asset_id, tenant_id, reason)
		SELECT DISTINCT f.asset_id, f.tenant_id, '` + scoring.ReasonIntel + `'
		FROM findings f
		JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id AND a.deleted_at IS NULL
		WHERE ` + open + ` AND f.cve_id IS NOT NULL AND f.cve_id <> ''
		  AND COALESCE(f.is_in_kev, false) <> EXISTS (SELECT 1 FROM kev_catalog k WHERE k.cve_id = f.cve_id)
		ORDER BY f.asset_id
		ON CONFLICT (asset_id) DO UPDATE SET enqueued_at = EXCLUDED.enqueued_at
			WHERE finding_priority_queue.enqueued_at > EXCLUDED.enqueued_at`
	var total int64
	for _, q := range []string{epss, kev} {
		var res sql.Result
		var err error
		for attempt := 0; attempt < 3; attempt++ {
			res, err = execWithTimeout(ctx, r.db.DB, timeoutHeavy, q)
			if !isForeignKeyViolation(err) {
				break
			}
		}
		if err != nil {
			return total, fmt.Errorf("enqueue intel changes: %w", err)
		}
		n, _ := res.RowsAffected()
		total += n
	}
	n, err := r.enqueueFeedExploitationChanges(ctx)
	total += n
	if err != nil {
		return total, err
	}
	return total, nil
}

// enqueueFeedExploitationChanges queues, tenant by tenant, the assets of
// open findings whose stored feed exploitation value (exploit_feed) differs
// from the CISA SSVC value of their CVE: a new value, a changed one, or one
// the feed dropped. Only the value is compared, not the publisher's date, so
// a re-dated but unchanged value queues nothing. The worker then writes the
// rows whose derived values changed (SavePriorities).
func (r *ScoringRepository) enqueueFeedExploitationChanges(ctx context.Context) (int64, error) {
	tenants, err := r.tenantIDs(ctx)
	if err != nil {
		return 0, err
	}
	q := `
		INSERT INTO finding_priority_queue (asset_id, tenant_id, reason)
		SELECT DISTINCT f.asset_id, f.tenant_id, '` + scoring.ReasonIntel + `'
		FROM findings f
		JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id AND a.deleted_at IS NULL
		LEFT JOIN vuln_ssvc s ON s.cve_id = f.cve_id
		WHERE f.tenant_id = $1 AND ` + vulnerability.OpenStatusSQL("f.status") + `
		  AND f.cve_id IS NOT NULL AND f.cve_id <> ''
		  AND (s.cve_id IS NOT NULL OR f.exploit_feed IS NOT NULL)
		  AND f.exploit_feed IS DISTINCT FROM s.exploitation
		ORDER BY f.asset_id
		ON CONFLICT (asset_id) DO UPDATE SET enqueued_at = EXCLUDED.enqueued_at
			WHERE finding_priority_queue.enqueued_at > EXCLUDED.enqueued_at`
	var total int64
	for _, tid := range tenants {
		var res sql.Result
		for attempt := 0; attempt < 3; attempt++ {
			res, err = execWithTimeout(ctx, r.db.DB, timeoutHeavy, q, tid)
			if !isForeignKeyViolation(err) {
				break
			}
		}
		if err != nil {
			return total, fmt.Errorf("enqueue feed exploitation changes: %w", err)
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, nil
}

// SavePriorities writes what a finding-priority pass computed, and only
// that: class and reason (unless a person overrode the class), derived
// reachability, the EPSS / KEV / feed exploitation enrichment and the SLA
// deadline and status.
// The deadline only tightens (min of the stored and the computed one, a
// missing computation keeps the stored one), so a pass that read the row
// before a concurrent tightening cannot undo it; the findings trigger
// trg_findings_sla_deadline_guard enforces the same rule for every writer.
// Only a finding that is still open is written, so a finding closed while
// the pass ran stays frozen, and no other column (status, assignee, ...) a
// concurrent edit may have changed is overwritten. One statement writes up to
// savePriorityBatch findings (UPDATE ... FROM VALUES), so a pass over a large
// tenant costs one round trip per batch, not one per finding. Returns how
// many rows were written.
func (r *ScoringRepository) SavePriorities(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding) (int, error) {
	// One row per finding (the last copy wins): UPDATE ... FROM VALUES must
	// not see one id twice.
	seen := make(map[shared.ID]int, len(findings))
	rows := make([]*vulnerability.Finding, 0, len(findings))
	for _, f := range findings {
		if f == nil {
			continue
		}
		if i, dup := seen[f.ID()]; dup {
			rows[i] = f
			continue
		}
		seen[f.ID()] = len(rows)
		rows = append(rows, f)
	}
	saved := 0
	err := forEachStatementChunk(len(rows), savePriorityParams, 1, savePriorityBatch, func(start, end int) error {
		values := make([]string, 0, end-start)
		args := make([]any, 1, 1+(end-start)*savePriorityParams)
		args[0] = tenantID.String()
		for _, f := range rows[start:end] {
			n := len(args)
			values = append(values, fmt.Sprintf(
				"($%d::uuid, $%d::varchar, $%d::text, $%d::boolean, $%d::integer, $%d::numeric, $%d::numeric, "+
					"$%d::boolean, $%d::date, $%d::timestamptz, $%d::varchar, $%d::boolean, "+
					"$%d::text, $%d::text, $%d::timestamptz)",
				n+1, n+2, n+3, n+4, n+5, n+6, n+7, n+8, n+9, n+10, n+11, n+12, n+13, n+14, n+15))
			args = append(args, f.ID().String(),
				nullPriorityClass(f.PriorityClass()), nullString(f.PriorityClassReason()),
				f.IsReachable(), f.ReachableFromCount(),
				nullFloat64(f.EPSSScore()), nullFloat64(f.EPSSPercentile()), f.IsInKEV(), nullTime(f.KEVDueDate()),
				nullTime(f.SLADeadline()), string(f.SLAStatus()), f.SLAKEVCapped())
			args = append(args, findingExploitFeedArgs(f)...)
		}
		// The rows are locked first in the global order of findings rows
		// (finding_lock_order.go), so a pass never deadlocks with an ingest
		// writing the same findings.
		open := `f.tenant_id = $1 AND f.id = v.id AND ` + vulnerability.OpenStatusSQL("f.status")
		q := `
		WITH v(id, class, reason, reachable, reach_from, epss, epss_pct, kev, kev_due, sla, sla_status, sla_kev,
			feed, feed_source, feed_at) AS (
			VALUES ` + strings.Join(values, ", ") + `
		), ` + findingLockCTE("findings f, v", open) + `
		UPDATE findings f SET
			priority_class = CASE WHEN f.priority_class_override THEN f.priority_class ELSE v.class END,
			priority_class_reason = CASE WHEN f.priority_class_override THEN f.priority_class_reason ELSE v.reason END,
			is_reachable = v.reachable, reachable_from_count = v.reach_from,
			epss_score = v.epss, epss_percentile = v.epss_pct, is_in_kev = v.kev, kev_due_date = v.kev_due,
			exploit_feed = v.feed, exploit_feed_source = v.feed_source, exploit_feed_at = v.feed_at,
			sla_deadline = CASE
				WHEN v.sla IS NULL THEN f.sla_deadline
				WHEN f.sla_deadline IS NULL THEN v.sla
				ELSE LEAST(f.sla_deadline, v.sla) END,
			sla_status = CASE
				WHEN v.sla IS NULL THEN f.sla_status
				WHEN f.sla_deadline IS NULL OR v.sla < f.sla_deadline THEN v.sla_status
				ELSE f.sla_status END,
			-- The known exploited cap flag follows the deadline kept.
			sla_kev_capped = CASE
				WHEN v.sla IS NULL THEN f.sla_kev_capped
				WHEN f.sla_deadline IS NULL OR v.sla < f.sla_deadline THEN v.sla_kev
				ELSE f.sla_kev_capped END,
			updated_at = now()
		FROM locked l, v
		WHERE f.id = l.locked_id AND ` + open
		var res sql.Result
		err := retryWriteConflict(ctx, func() error {
			var execErr error
			res, execErr = r.db.ExecContext(ctx, q, args...)
			return execErr
		})
		if err != nil {
			return fmt.Errorf("save finding priorities: %w", err)
		}
		n, _ := res.RowsAffected()
		saved += int(n)
		return nil
	})
	return saved, err
}

// savePriorityParams is the bind parameters per finding in SavePriorities;
// savePriorityBatch caps the findings per statement (rows locked at once).
const (
	savePriorityParams = 15
	savePriorityBatch  = 1000
)

// epssRefreshBatch bounds one EPSS refresh statement (rows locked at once).
const epssRefreshBatch = 2000

// RefreshFindingEPSS writes the catalog EPSS score onto every
// open finding whose CVE's catalog score differs from the stored one: a
// plain column update, tenant by tenant, in batches of epssRefreshBatch
// (rows another writer holds are skipped and picked up by the next run).
// Run it after EnqueueIntelChanges, which compares the stored values with
// the catalog to find threshold crossings. Closed findings keep the values
// they had when closed. Returns how many findings were written.
//
// The catalog keeps more decimals than the finding column, so the score is
// rounded to the column's scale before both the comparison and the write; a
// raw comparison never settles and the batch loop would not end.
//
// Only the score is compared and written. The percentile is a rank that moves
// for almost every CVE on every feed; copying it rewrote nearly every open
// finding daily. A finding's stored percentile is the one in force when its
// score last moved (or when it was scored); the current rank is the catalog's.
func (r *ScoringRepository) RefreshFindingEPSS(ctx context.Context) (int64, error) {
	tenants, err := r.tenantIDs(ctx)
	if err != nil {
		return 0, err
	}
	q := `
		WITH s AS MATERIALIZED (
			SELECT f2.id, e.epss_score::numeric(6,5) AS epss_score
			FROM findings f2
			JOIN epss_scores e ON e.cve_id = f2.cve_id
			WHERE f2.tenant_id = $1 AND ` + vulnerability.OpenStatusSQL("f2.status") + `
			  AND f2.epss_score IS DISTINCT FROM e.epss_score::numeric(6,5)
			ORDER BY f2.id
			LIMIT $2
			FOR UPDATE OF f2 SKIP LOCKED
		)
		UPDATE findings f SET epss_score = s.epss_score
		FROM s
		WHERE f.tenant_id = $1 AND f.id = s.id`
	var total int64
	for _, tid := range tenants {
		for {
			if err := ctx.Err(); err != nil {
				return total, err
			}
			res, err := execWithTimeout(ctx, r.db.DB, timeoutBatch, q, tid, epssRefreshBatch)
			if err != nil {
				return total, fmt.Errorf("refresh finding epss: %w", err)
			}
			n, _ := res.RowsAffected()
			total += n
			if n < epssRefreshBatch {
				break
			}
		}
	}
	return total, nil
}

// tenantIDs lists every tenant id.
func (r *ScoringRepository) tenantIDs(ctx context.Context) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT id FROM tenants ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list tenants for finding priority reconcile: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var tenants []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan tenant: %w", err)
		}
		tenants = append(tenants, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate tenants: %w", err)
	}
	return tenants, nil
}

// lastModelChangeAssets bounds the list of assets behind a model change.
const lastModelChangeAssets = 5

// LastModelChange returns what the newest priority model did to the tenant's
// open findings, nil when it has not ranked any. The counts are the
// organization's; only assets in scope are named and counted (nil: all), by the
// open findings the reader may see.
func (r *ScoringRepository) LastModelChange(ctx context.Context, tenantID shared.ID, scope *shared.DataScope) (*scoring.LastModelChange, error) {
	c := scoring.LastModelChange{Limited: scope != nil}
	err := r.db.QueryRowContext(ctx, `
		SELECT c.id, c.created_at, i.notified_at IS NOT NULL, i.findings_checked, i.findings_changed,
			i.findings_raised, i.raised_to_p0, i.findings_lowered, i.deadlines_tightened
		FROM scoring_change_impacts i JOIN scoring_changes c ON c.id = i.scoring_change_id
		WHERE i.tenant_id = $1 AND c.kind = 'finding_priority' AND c.source = 'platform_model' AND c.model_version = $2`,
		tenantID.String(), scoring.PriorityModelVersion).Scan(&c.ChangeID, &c.At, &c.Finished, &c.Checked, &c.Changed,
		&c.Raised, &c.RaisedToP0, &c.Lowered, &c.DeadlinesTightened)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil //nolint:nilnil // no change is an answer, not an error
	}
	if err != nil {
		return nil, fmt.Errorf("last model change: %w", err)
	}
	cond, args := sqlTrue, []any{tenantID.String(), lastModelChangeAssets}
	if scope != nil {
		scoped, scopeArgs := dataScopeCondAt("a.id", scope, 3)
		cond, args = scoped, append(args, scopeArgs...)
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT a.id, a.name, COALESCE(min(f.priority_class), ''), count(*), a.exposure, count(*) OVER ()
		FROM assets a JOIN findings f ON f.tenant_id = a.tenant_id AND f.asset_id = a.id AND `+vulnerability.OpenStatusSQL("f.status")+`
			AND `+findingViewerCond(ctx, "f", "$1", scope)+`
		WHERE a.tenant_id = $1 AND a.deleted_at IS NULL AND NOT out_of_scope_hides(a.out_of_scope_kind)
			AND a.is_internet_accessible AND a.exposure <> 'public' AND `+cond+`
		GROUP BY a.id, a.name, a.exposure
		ORDER BY min(f.priority_class) NULLS LAST, count(*) DESC, a.name, a.id
		LIMIT $2`, args...)
	if err != nil {
		return nil, fmt.Errorf("assets of the last model change: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			a  scoring.ModelChangeAsset
			id string
		)
		if err := rows.Scan(&id, &a.Name, &a.Class, &a.OpenFindings, &a.Exposure, &c.AssetsTotal); err != nil {
			return nil, fmt.Errorf("scan asset of the last model change: %w", err)
		}
		if a.ID, err = shared.IDFromString(id); err != nil {
			return nil, fmt.Errorf("asset of the last model change: %w", err)
		}
		c.Assets = append(c.Assets, a)
	}
	return &c, rows.Err()
}
