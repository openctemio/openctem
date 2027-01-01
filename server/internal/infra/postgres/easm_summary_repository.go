package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/easm"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	"github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// EASMSummaryRepository answers the EASM overview (RFC-036 §6.10
// GET /easm/summary) with a handful of aggregate queries. Every query is
// tenant-scoped; a non-nil data scope narrows asset-bound rows to the
// caller's assets (user_accessible_assets), exactly as the asset list does.
type EASMSummaryRepository struct {
	db *DB
}

var _ easm.SummaryReader = (*EASMSummaryRepository)(nil)

// NewEASMSummaryRepository creates the repository.
func NewEASMSummaryRepository(db *DB) *EASMSummaryRepository {
	return &EASMSummaryRepository{db: db}
}

// EASMSurfaceTypes are the asset types the overview counts as the external
// surface (asset category external_surface).
var EASMSurfaceTypes = []string{"domain", "subdomain", "ip_address", "certificate"}

// notRejected excludes assets a person marked as not the tenant's: they stay
// in the attribution counts but are not part of the surface, its new-asset
// windows or its exposures.
const notRejected = ` AND NOT EXISTS (SELECT 1 FROM asset_attributions rj WHERE rj.asset_id = %s AND rj.state = 'rejected')`

func notRejectedFor(col string) string { return fmt.Sprintf(notRejected, col) }

// AttributedSQL is the attributed-inventory condition for an asset id column
// (attribution.AttributedSQL). Counts and metrics use it, so discovery noise
// never inflates the organization's surface or risk (research/124). Provider
// addresses (attribution.IsProviderAddress) are third-party infrastructure:
// out of both populations (research/531 D6).
func AttributedSQL(col string) string { return attribution.AttributedSQL(col) }

// inventory keeps the whole inventory (attribution.InInventory): discovered
// assets included, the review queue and rejected assets left out.
var inventory = ` AND NOT EXISTS (SELECT 1 FROM asset_attributions iv WHERE iv.asset_id = %s AND (iv.state IN ('needs_review', 'candidate', 'rejected') OR ` +
	attribution.ProviderAddressSQL("iv") + `))`

// MetricsInventorySQL is the population a metric counts for an asset id
// column: the attributed inventory, or the whole inventory when the request
// asks for discovered assets too (shared.WithDiscoveredAssets).
func MetricsInventorySQL(ctx context.Context, col string) string {
	if shared.DiscoveredAssetsIncluded(ctx) {
		return fmt.Sprintf(inventory, col)
	}
	return AttributedSQL(col)
}

// metricsCounts reports whether a recorded state is in the population a
// metric counts (see MetricsInventorySQL).
func metricsCounts(ctx context.Context, s attribution.State) bool {
	if shared.DiscoveredAssetsIncluded(ctx) {
		return attribution.InInventory(s)
	}
	return attribution.Attributed(s)
}

// scopeClause returns the SQL that narrows an asset id column to the data
// scope (dataScopeCondAt: scope rows for a restricted scope, and never an
// asset hidden from the caller), with its args appended; empty when the
// caller is unrestricted (nil).
func scopeClause(col string, scope *shared.DataScope, args []any) (string, []any) {
	if scope == nil {
		return "", args
	}
	cond, sargs := dataScopeCondAt(col, scope, len(args)+1)
	return " AND " + cond, append(args, sargs...)
}

// Summary computes the overview. scope nil = unrestricted.
func (r *EASMSummaryRepository) Summary(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, now time.Time, topN int) (*easm.SummaryData, error) {
	out := &easm.SummaryData{
		AssetsByType: map[string]int{}, AttributionByState: map[string]int{},
		OpenBySeverity: map[string]int{}, OpenByType: map[string]int{},
	}
	tid := tenantID.String()

	if err := r.surfaceCounts(ctx, tenantID, scope, out); err != nil {
		return nil, err
	}

	// Review queue age, internet-facing services, new assets.
	var oldest sql.NullTime
	args := []any{tid}
	sc, args := scopeClause("aa.asset_id", scope, args)
	if err := r.db.QueryRowContext(ctx, `
		SELECT min(aa.created_at) FROM asset_attributions aa
		WHERE aa.tenant_id = $1 AND aa.state IN ('needs_review', 'candidate') AND aa.follows_host_id IS NULL
		  AND NOT EXISTS (SELECT 1 FROM assets h WHERE h.id = aa.asset_id AND h.tenant_id = $1 AND out_of_scope_hides(h.out_of_scope_kind))`+sc, args...).Scan(&oldest); err != nil {
		return nil, fmt.Errorf("easm review age: %w", err)
	}
	out.OldestReviewSince = nullTimeValue(oldest)

	// The review queue by the rule that put each asset there.
	byReason, err := r.reviewByReason(ctx, tenantID, scope)
	if err != nil {
		return nil, err
	}
	out.ReviewByReason = byReason

	args = []any{tid}
	sc, args = scopeClause("a.id", scope, args)
	if err := r.db.QueryRowContext(ctx, `
		SELECT count(*) FROM assets a
		WHERE a.deleted_at IS NULL AND a.tenant_id = $1 AND a.asset_type = 'service' AND `+asset.InternetFacingSQL("a")+` AND a.status <> 'archived' AND NOT out_of_scope_hides(a.out_of_scope_kind)`+MetricsInventorySQL(ctx, "a.id")+sc,
		args...).Scan(&out.ExposedServices); err != nil {
		return nil, fmt.Errorf("easm exposed services: %w", err)
	}

	var cycle sql.NullTime
	if err := r.db.QueryRowContext(ctx, `
		SELECT max(activated_at) FROM ctem_cycles WHERE tenant_id = $1 AND activated_at IS NOT NULL`, tid).Scan(&cycle); err != nil {
		return nil, fmt.Errorf("easm cycle start: %w", err)
	}
	out.CycleStart = nullTimeValue(cycle)
	cycleFrom := now.Add(100 * 365 * 24 * time.Hour) // no cycle: count nothing
	if out.CycleStart != nil {
		cycleFrom = *out.CycleStart
	}
	args = []any{tid, pq.Array(EASMSurfaceTypes), now.Add(-7 * 24 * time.Hour), now.Add(-30 * 24 * time.Hour), cycleFrom}
	sc, args = scopeClause("a.id", scope, args)
	if err := r.db.QueryRowContext(ctx, `
		SELECT count(*) FILTER (WHERE a.first_seen >= $3),
		       count(*) FILTER (WHERE a.first_seen >= $4),
		       count(*) FILTER (WHERE a.first_seen >= $5)
		FROM assets a
		WHERE a.deleted_at IS NULL AND a.tenant_id = $1 AND a.asset_type = ANY($2) AND a.status <> 'archived' AND NOT out_of_scope_hides(a.out_of_scope_kind)`+MetricsInventorySQL(ctx, "a.id")+sc,
		args...).Scan(&out.NewSince7d, &out.NewSince30d, &out.NewSinceCycle); err != nil {
		return nil, fmt.Errorf("easm new assets: %w", err)
	}

	if err := r.exposureCounts(ctx, tenantID, scope, out); err != nil {
		return nil, err
	}
	risks, err := r.topRisks(ctx, tenantID, scope, topN)
	if err != nil {
		return nil, err
	}
	out.TopRisks = risks
	if out.WaitingReview, err = r.waitingReview(ctx, tenantID, scope); err != nil {
		return nil, err
	}

	// CT monitoring freshness (tenant-level; not asset-bound).
	var oldestOK sql.NullTime
	err = r.db.QueryRowContext(ctx, `
		SELECT count(*),
		       count(*) FILTER (WHERE consecutive_failures > 0),
		       count(*) FILTER (WHERE last_success_at IS NULL),
		       min(last_success_at)
		FROM ct_monitor_state WHERE tenant_id = $1`, tid).Scan(&out.CTWatched, &out.CTFailing, &out.CTNeverSucceeded, &oldestOK)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("easm ct freshness: %w", err)
	}
	out.CTOldestSuccess = nullTimeValue(oldestOK)
	return out, nil
}

// reviewByReason counts the review queue (needs_review, candidate) by the
// rule that set each record, narrowed to the data scope. Children that
// follow their host are counted under the host, not as rows.
func (r *EASMSummaryRepository) reviewByReason(ctx context.Context, tenantID shared.ID, scope *shared.DataScope) (map[string]int, error) {
	args := []any{tenantID.String()}
	sc, args := scopeClause("aa.asset_id", scope, args)
	rows, err := r.db.QueryContext(ctx, `
		SELECT aa.reason, count(*) FROM asset_attributions aa
		JOIN assets a ON a.id = aa.asset_id AND a.tenant_id = aa.tenant_id AND a.deleted_at IS NULL AND NOT out_of_scope_hides(a.out_of_scope_kind)
		WHERE aa.tenant_id = $1 AND aa.state IN ('needs_review', 'candidate') AND aa.follows_host_id IS NULL`+sc+`
		GROUP BY 1`, args...)
	if err != nil {
		return nil, fmt.Errorf("easm review by reason: %w", err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var reason string
		var n int
		if err := rows.Scan(&reason, &n); err != nil {
			return nil, err
		}
		out[reason] = n
	}
	return out, rows.Err()
}

// surfaceCounts fills the surface by type and attribution state.
func (r *EASMSummaryRepository) surfaceCounts(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, out *easm.SummaryData) error {
	args := []any{tenantID.String(), pq.Array(EASMSurfaceTypes)}
	sc, args := scopeClause("a.id", scope, args)
	rows, err := r.db.QueryContext(ctx, `
		SELECT a.asset_type, COALESCE(aa.state, ''), COALESCE(`+attribution.ProviderAddressSQL("aa")+`, false), count(*)
		FROM assets a
		LEFT JOIN asset_attributions aa ON aa.asset_id = a.id
		WHERE a.deleted_at IS NULL AND a.tenant_id = $1 AND a.asset_type = ANY($2) AND a.status <> 'archived' AND NOT out_of_scope_hides(a.out_of_scope_kind)`+sc+`
		GROUP BY 1, 2, 3`, args...)
	if err != nil {
		return fmt.Errorf("easm surface counts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var typ, state string
		var provider bool
		var n int
		if err := rows.Scan(&typ, &state, &provider, &n); err != nil {
			return err
		}
		// A provider address stays in its attribution state's count but is
		// not part of the surface (research/531 D6).
		if !provider && metricsCounts(ctx, attribution.State(state)) {
			out.AssetsByType[typ] += n
		}
		out.AttributionByState[state] += n
	}
	return rows.Err()
}

// exposureCounts fills the open external exposures by severity and type.
func (r *EASMSummaryRepository) exposureCounts(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, out *easm.SummaryData) error {
	args := []any{tenantID.String(), pq.Array(surfaceEventTypes())}
	sc, args := scopeClause("e.asset_id", scope, args)
	rows, err := r.db.QueryContext(ctx, `
		SELECT e.severity, e.event_type, count(*)
		FROM exposure_events e
		WHERE e.tenant_id = $1 AND e.state IN ('active', 'in_progress') AND e.event_type = ANY($2)
		  AND `+notOfDeletedAssetSQL("e.asset_id")+MetricsInventorySQL(ctx, "e.asset_id")+sc+`
		GROUP BY 1, 2`, args...)
	if err != nil {
		return fmt.Errorf("easm exposures: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var sev, typ string
		var n int
		if err := rows.Scan(&sev, &typ, &n); err != nil {
			return err
		}
		out.OpenBySeverity[sev] += n
		out.OpenByType[typ] += n
	}
	return rows.Err()
}

// surfaceEventTypes is the attack surface's exposure types as query values.
func surfaceEventTypes() []string {
	types := exposure.SurfaceEventTypes()
	out := make([]string, len(types))
	for i, t := range types {
		out[i] = string(t)
	}
	return out
}

// waitingReview counts the open exposures on assets waiting for a decision
// (needs_review, candidate): left out of every figure above until someone
// decides, and told apart so they are not lost.
func (r *EASMSummaryRepository) waitingReview(ctx context.Context, tenantID shared.ID, scope *shared.DataScope) (int, error) {
	args := []any{tenantID.String(), pq.Array(surfaceEventTypes())}
	sc, args := scopeClause("e.asset_id", scope, args)
	var n int
	if err := r.db.QueryRowContext(ctx, `
		SELECT count(*)
		FROM exposure_events e
		WHERE e.tenant_id = $1 AND e.state IN ('active', 'in_progress') AND e.event_type = ANY($2)
		  AND NOT e.asset_out_of_scope AND `+notOfDeletedAssetSQL("e.asset_id")+`
		  AND EXISTS (SELECT 1 FROM asset_attributions w WHERE w.asset_id = e.asset_id AND w.tenant_id = $1
		              AND w.state IN ('needs_review', 'candidate'))`+sc, args...).Scan(&n); err != nil {
		return 0, fmt.Errorf("easm exposures waiting for review: %w", err)
	}
	return n, nil
}

// topRisks lists the most severe open external exposures (medium and up).
func (r *EASMSummaryRepository) topRisks(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, topN int) ([]easm.RiskRow, error) {
	args := []any{tenantID.String(), pq.Array(surfaceEventTypes()), topN}
	sc, args := scopeClause("e.asset_id", scope, args)
	// One row per issue (type, severity, title): the same issue on many
	// assets is one row with its count, represented by the most recently
	// seen exposure. Most severe first, then the widest spread.
	rows, err := r.db.QueryContext(ctx, `
		WITH open AS (
			SELECT e.id, e.event_type, e.severity, e.title, e.asset_id, a.name AS asset_name, e.last_seen_at
			FROM exposure_events e
			LEFT JOIN assets a ON a.id = e.asset_id AND a.tenant_id = e.tenant_id
			WHERE e.tenant_id = $1 AND e.state IN ('active', 'in_progress') AND e.event_type = ANY($2)
			  AND e.severity IN ('critical', 'high', 'medium')
			  AND (a.id IS NULL OR a.deleted_at IS NULL)`+MetricsInventorySQL(ctx, "e.asset_id")+sc+`
		)
		SELECT (array_agg(o.id ORDER BY o.last_seen_at DESC, o.id DESC))[1],
		       o.event_type, o.severity, o.title,
		       (array_agg(o.asset_id ORDER BY o.last_seen_at DESC, o.id DESC))[1],
		       (array_agg(o.asset_name ORDER BY o.last_seen_at DESC, o.id DESC))[1],
		       max(o.last_seen_at), count(*), count(DISTINCT o.asset_id)
		FROM open o
		GROUP BY o.event_type, o.severity, o.title
		ORDER BY CASE o.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END,
		         count(*) DESC, max(o.last_seen_at) DESC, o.title
		LIMIT $3`, args...)
	if err != nil {
		return nil, fmt.Errorf("easm top risks: %w", err)
	}
	defer rows.Close()
	var out []easm.RiskRow
	for rows.Next() {
		var rk easm.RiskRow
		var assetID, assetName sql.NullString
		if err := rows.Scan(&rk.ID, &rk.Type, &rk.Severity, &rk.Title, &assetID, &assetName, &rk.LastSeen, &rk.Count, &rk.Assets); err != nil {
			return nil, err
		}
		if assetID.Valid {
			rk.AssetID = &assetID.String
		}
		if assetName.Valid {
			rk.AssetName = &assetName.String
		}
		out = append(out, rk)
	}
	return out, rows.Err()
}
