package postgres

// Reads and triage writes of emerging-threat alerts for the API
// (docs/rfcs/RFC-117-emerging-threat-alerts.md §4). A viewer sees an alert
// only when at least one of its assets is in their data scope, and only the
// assets, host counts and findings in scope.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/threatalert"
)

// alertHostKeySQL is the host an alert asset belongs to: the key the planner
// stored with it (threatalert.HostKey), or the asset itself for a row written
// before keys were stored (until the start-up backfill reaches it, such a row
// counts as a host of its own).
const alertHostKeySQL = `COALESCE(NULLIF(taa.host_key, ''), 'a:' || taa.asset_id::text)`

// alertCounts is the open-alert summary of a viewer and how many alerts
// they see in any state (Seen: zero means no alert ever affected an asset in
// their scope).
type alertCounts struct {
	threatalert.Summary
	Seen int
}

// alertSummary counts the alerts a viewer sees: the list's summary strip and
// the dashboard's emerging-threats widget read this one statement, so a
// level's figure equals the list filtered to that level and the open state.
func alertSummary(ctx context.Context, db *DB, tenantID shared.ID, scope *shared.DataScope, view threatalert.View) (alertCounts, error) {
	from, args, err := alertsInScope(ctx, db, tenantID, scope, everyAlert)
	if err != nil {
		return alertCounts{}, err
	}
	tx, err := beginAlertRead(ctx, db)
	if err != nil {
		return alertCounts{}, err
	}
	defer func() { _ = tx.Rollback() }()
	//nolint:gosec // G202: fixed SQL, the scope predicate binds its values
	out, _, _, err := scanAlertCounts(tx.QueryRowContext(ctx, `SELECT `+summaryColumns(view)+`, 0, '{}'::text[]`+from, args...))
	if err != nil {
		return alertCounts{}, fmt.Errorf("alert summary: %w", err)
	}
	return out, nil
}

// summaryColumns are the counts scanAlertCounts reads. The tiles count
// within the open view asked for, or over every open alert.
func summaryColumns(view threatalert.View) string {
	in := openAlertSQL
	if view == threatalert.ViewAffected || view == threatalert.ViewUnsure {
		in = alertViewSQL(view)
	}
	count := func(cond string) string { return `count(*) FILTER (WHERE ` + cond + `)` }
	return strings.Join([]string{
		`count(*)`,
		count(alertViewSQL(threatalert.ViewAffected)),
		count(alertViewSQL(threatalert.ViewUnsure)),
		count(alertViewSQL(threatalert.ViewClosed)),
		count(in),
		count(in + ` AND a.state = 'new'`),
		count(in + ` AND vs.level = 'immediate'`),
		count(in + ` AND vs.level = 'digest'`),
		count(in + ` AND vs.level = 'listed'`),
		count(in + ` AND a.in_kev`),
		count(in + ` AND vc.i > 0`),
	}, ", ")
}

// scanAlertCounts reads summaryColumns, then the number of matching alerts and
// the ids of the page asked for.
func scanAlertCounts(row *sql.Row) (alertCounts, int, pq.StringArray, error) {
	var c alertCounts
	var total int
	var ids pq.StringArray
	err := row.Scan(&c.Seen, &c.Affected, &c.Unsure, &c.Closed, &c.Open, &c.New, &c.Immediate, &c.Digest, &c.Listed,
		&c.KEV, &c.InternetFacing, &total, &ids)
	return c, total, ids, err
}

// List (see threatalert.ReadStore). The counts, the total and the page's ids
// come from one pass over the relation, so they always agree; the page's rows
// are then read by id.
func (r *ThreatAlertRepository) List(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, f threatalert.ListFilter) ([]threatalert.Alert, int, threatalert.Summary, error) {
	var sum threatalert.Summary
	from, args, err := alertsInScope(ctx, r.db, tenantID, scope, everyAlert)
	if err != nil {
		return nil, 0, sum, err
	}
	where := ""
	add := func(clause string, v any) {
		args = append(args, v)
		where += " AND " + strings.ReplaceAll(clause, "?", "$"+strconv.Itoa(len(args)))
	}
	if f.View != "" {
		where += " AND " + alertViewSQL(f.View)
	}
	if f.Level != "" {
		add("vs.level = ?", string(f.Level))
	}
	if len(f.States) > 0 {
		states := make([]string, 0, len(f.States))
		for _, s := range f.States {
			states = append(states, string(s))
		}
		add("a.state = ANY(?::text[])", pq.Array(states))
	}
	if f.Tier != "" {
		add(alertTierSQL+" = ?", string(f.Tier))
	}
	if f.InternetOnly {
		where += " AND vc.i > 0"
	}
	if f.KEVOnly {
		where += " AND a.in_kev"
	}
	if s := strings.TrimSpace(f.Search); s != "" {
		// Both placeholders take the same argument.
		add("(a.vuln_id ILIKE ? OR vs.title ILIKE ?)", "%"+escapeLikePattern(s)+"%")
	}
	tx, err := beginAlertRead(ctx, r.db)
	if err != nil {
		return nil, 0, sum, err
	}
	defer func() { _ = tx.Rollback() }()
	per := max(1, min(f.PerPage, 200))
	first := (max(1, f.Page) - 1) * per
	args = append(args, first+1, first+per)
	order := `CASE vs.level WHEN 'immediate' THEN 0 WHEN 'digest' THEN 1 ELSE 2 END, vs.ets DESC, a.updated_at DESC, a.id`
	if f.View == threatalert.ViewClosed {
		order = `COALESCE(a.resolved_at, a.state_changed_at, a.updated_at) DESC, a.id`
	}
	match := `(TRUE` + where + `)`
	//nolint:gosec // G202: fixed SQL, every value is bound
	counts, total, ids, err := scanAlertCounts(tx.QueryRowContext(ctx, `SELECT `+summaryColumns(f.View)+`, count(*) FILTER (WHERE `+match+`),
			COALESCE((array_agg(a.id::text ORDER BY `+order+`) FILTER (WHERE `+match+`))[$`+strconv.Itoa(len(args)-1)+`::int:$`+strconv.Itoa(len(args))+`::int], '{}')`+from, args...))
	if err != nil {
		return nil, 0, sum, fmt.Errorf("count alerts: %w", err)
	}
	sum = counts.Summary
	if len(ids) == 0 {
		return []threatalert.Alert{}, total, sum, nil
	}
	from, base, err := alertsInScope(ctx, r.db, tenantID, scope, oneAlert)
	if err != nil {
		return nil, 0, sum, err
	}
	base = append(base, ids)
	at := "$" + strconv.Itoa(len(base))
	//nolint:gosec // G202: fixed SQL, every value is bound
	rows, err := tx.QueryContext(ctx, `SELECT `+alertColumns+`, `+viewerColumns+from+`
		AND a.id = ANY(`+at+`::uuid[]) ORDER BY array_position(`+at+`::uuid[], a.id)`, base...)
	if err != nil {
		return nil, 0, sum, fmt.Errorf("list alerts: %w", err)
	}
	defer rows.Close()
	out := make([]threatalert.Alert, 0)
	for rows.Next() {
		var vc viewerFacts
		a, err := scanAlert(rows, vc.dest()...)
		if err != nil {
			return nil, 0, sum, fmt.Errorf("list alerts: %w", err)
		}
		vc.apply(a)
		out = append(out, *a)
	}
	return out, total, sum, rows.Err()
}

// Get (see threatalert.ReadStore). An alert with no asset in scope is not
// found.
func (r *ThreatAlertRepository) Get(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, id shared.ID) (*threatalert.Detail, error) {
	cond, sargs := inScopeAsset(scope, 3)
	assetArgs := append([]any{tenantID.String(), id.String()}, sargs...)
	facts, fargs, err := viewerFactsSQL(ctx, r.db, tenantID, scope, oneAlert, 3)
	if err != nil {
		return nil, err
	}
	args := append([]any{tenantID.String(), id.String()}, fargs...)
	var vc viewerFacts
	var inScope, total int
	a, err := scanAlert(r.db.QueryRowContext(ctx, `SELECT `+alertColumns+`, `+viewerColumns+`, vc.n,
			(SELECT count(*) FROM threat_alert_assets t WHERE t.tenant_id = a.tenant_id AND t.alert_id = a.id)
		FROM threat_alerts a `+facts+`
		WHERE a.tenant_id = $1 AND a.id = $2 AND vc.n > 0`, args...), append(vc.dest(), &inScope, &total)...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, threatalert.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get alert: %w", err)
	}
	vc.apply(a)
	d := &threatalert.Detail{Alert: *a, AllInScope: inScope == total}

	rows, err := r.db.QueryContext(ctx, `
		SELECT taa.asset_id, a.name, a.asset_type, taa.match_kind, taa.confidence, taa.internet_facing, taa.criticality,
			taa.product, taa.version_seen, taa.finding_id, COALESCE(f.status, ''), tm.task_id
		FROM threat_alert_assets taa
		JOIN assets a ON a.tenant_id = taa.tenant_id AND a.id = taa.asset_id
		LEFT JOIN findings f ON f.tenant_id = taa.tenant_id AND f.id = taa.finding_id
		LEFT JOIN remediation_task_members tm ON tm.tenant_id = taa.tenant_id AND tm.finding_id = taa.finding_id
			AND tm.left_at IS NULL AND tm.role = 'primary'
		WHERE taa.tenant_id = $1 AND taa.alert_id = $2 AND `+cond+`
		ORDER BY CASE taa.match_kind WHEN 'confirmed' THEN 0 WHEN 'likely' THEN 1 ELSE 2 END, taa.internet_facing DESC, a.name
		LIMIT 1000`, assetArgs...)
	if err != nil {
		return nil, fmt.Errorf("alert assets: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var v threatalert.AssetView
		var kind string
		var finding, task sql.NullString
		if err := rows.Scan(&v.AssetID, &v.Name, &v.Type, &kind, &v.Confidence, &v.InternetFacing, &v.Criticality,
			&v.Product, &v.Version, &finding, &v.FindingStatus, &task); err != nil {
			return nil, fmt.Errorf("alert assets: %w", err)
		}
		v.Kind, v.TenantID = threatalert.MatchKind(kind), tenantID
		if finding.Valid {
			if fid, err := shared.IDFromString(finding.String); err == nil {
				v.FindingID = &fid
			}
		}
		if task.Valid {
			if tid, err := shared.IDFromString(task.String); err == nil {
				v.TaskID = &tid
			}
		}
		d.Assets = append(d.Assets, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	vuln, err := r.Vuln(ctx, a.VulnID, time.Time{})
	if err != nil {
		return nil, err
	}
	if vuln != nil {
		d.Vuln = *vuln
	}
	// A card's timeline holds its own events and those of the
	// vulnerabilities it groups.
	keys := append([]string{a.VulnID}, d.Vuln.Grouped...)
	if d.Vuln.CardID != "" {
		if d.Card, err = loadCard(ctx, r.db, d.Vuln.CardID); err != nil {
			return nil, err
		}
	}
	trows, err := r.db.QueryContext(ctx, `
		SELECT kind, at, source_at, detail FROM vuln_events WHERE vuln_id = ANY($1::text[]) ORDER BY at DESC, id DESC LIMIT 50`, pq.Array(keys))
	if err != nil {
		return nil, fmt.Errorf("alert timeline: %w", err)
	}
	defer trows.Close()
	for trows.Next() {
		var e threatalert.TimelineEntry
		var src sql.NullTime
		var detail []byte
		if err := trows.Scan(&e.Kind, &e.At, &src, &detail); err != nil {
			return nil, fmt.Errorf("alert timeline: %w", err)
		}
		e.SourceAt = timePtr(src)
		_ = json.Unmarshal(detail, &e.Detail)
		d.Timeline = append(d.Timeline, e)
	}
	return d, trows.Err()
}

// SetState (see threatalert.ReadStore).
func (r *ThreatAlertRepository) SetState(ctx context.Context, tenantID, id shared.ID, to threatalert.State, reason, note string, by shared.ID, at time.Time, suppressedUntil *time.Time) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE threat_alerts SET state = $3, state_reason = $4, state_note = $5, state_changed_by = $6, state_changed_at = $7,
			suppressed_until = $8,
			acknowledged_at = CASE WHEN $3 IN ('acknowledged', 'remediating') THEN COALESCE(acknowledged_at, $7) ELSE acknowledged_at END,
			resolved_at = CASE WHEN $3 = 'new' THEN NULL ELSE resolved_at END,
			updated_at = now()
		WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), id.String(), string(to), reason, note, nullIDPtr(&by), at, nullTime(suppressedUntil))
	if err != nil {
		return fmt.Errorf("set alert state: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return threatalert.ErrNotFound
	}
	return nil
}
