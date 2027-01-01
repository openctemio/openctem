package postgres

// The daily snapshot of the open findings (docs/architecture/dashboards.md,
// "Daily snapshot"): the figures of one organization on one UTC day, stored so
// that a later change of a finding, a service or a unit does not redraw them.

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/dashboardfact"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// daySnapshotTimeout bounds each statement of one organization's snapshot.
const daySnapshotTimeout = 2 * time.Minute

// DaySnapshotsDueForPlatform lists the organizations whose snapshot of at's
// day is missing or, in the last hour of the day, older than that hour
// (dashboardfact.SnapshotDueSince), in id order. One whose facts were never
// built is left out: it has no figures yet, and zeros would be wrong.
func (r *DashboardFactsRepository) DaySnapshotsDueForPlatform(ctx context.Context, at time.Time) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT s.tenant_id FROM dash_fact_status s
		WHERE s.rebuilt_at IS NOT NULL
		  AND NOT EXISTS (SELECT 1 FROM dash_open_day d
		                  WHERE d.tenant_id = s.tenant_id AND d.day = $1::date
		                    AND d.subject_kind = 'organization' AND d.taken_at >= $2)
		ORDER BY s.tenant_id`, at.UTC().Format(time.DateOnly), dashboardfact.SnapshotDueSince(at))
	if err != nil {
		return nil, fmt.Errorf("list due dashboard days: %w", err)
	}
	defer rows.Close()
	return scanFactIDs(rows)
}

// WriteDaySnapshot stores the organization's open findings as they are now
// under at's UTC day, replacing what the day had, and removes the days before
// the kept history. It returns the rows written: 0 when the organization is
// gone or being deleted.
func (r *DashboardFactsRepository) WriteDaySnapshot(ctx context.Context, tenantID shared.ID, at time.Time) (int, error) {
	if err := requireFactTenant(tenantID); err != nil {
		return 0, err
	}
	day := at.UTC().Format(time.DateOnly)
	var written int64
	err := withStatementTimeout(ctx, r.db.DB, daySnapshotTimeout, func(tx *sql.Tx) error {
		if ok, err := shareOrganization(ctx, tx, tenantID.String()); err != nil || !ok {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM dash_open_day WHERE tenant_id = $1 AND (day = $2::date OR day < dash_history_start())`,
			tenantID.String(), day); err != nil {
			return err
		}
		// Compiling the statement took twice as long as running it.
		if _, err := tx.ExecContext(ctx, `SET LOCAL jit = off`); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, daySnapshotSQL(tenantID), tenantID.String(), day, at.UTC(), pq.Array(dashboard.PriorityValues))
		if err != nil {
			return err
		}
		written, err = res.RowsAffected()
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("write dashboard day: %w", err)
	}
	return int(written), nil
}

// assetHasResponsibleOwnerSQL is true when the asset has an owner who answers
// for it: a user or a group, primary or secondary. Stakeholders and informed
// contacts do not count. The caller has filtered the asset by tenant.
func assetHasResponsibleOwnerSQL(assetID string) string {
	return "EXISTS (SELECT 1 FROM asset_owners ao WHERE ao.asset_id = " + assetID +
		" AND ao.ownership_type IN " + responsibleOwnerTypesSQL + ")"
}

// daySnapshotSQL counts with the predicates of the live widgets, for the whole
// organization: baseWhere over the facts, assetWhere over the assets and
// findingWhere over the findings. $1 is the tenant, the only argument they
// bind without a data scope; $2 the day, $3 the time, $4 the priority classes.
//
// A finding has one asset, so a subject that lists each of its assets once
// counts each finding once. The exact date of the oldest finding is in no
// fact: it is read from the findings, for the assets and classes the facts
// count as open.
func daySnapshotSQL(tenantID shared.ID) string {
	scope := dashboard.ReadScope{TenantID: tenantID}
	facts, assets, findings := baseWhere("s", tableState, scope), assetWhere(scope), findingWhere(scope)
	facts.add("s.lens = 'open'")
	findings.add(vulnerability.OpenStatusSQL("f.status"))
	findings.add(vulnerability.NotHeldSQL("f.verification_state"))
	findings.add("f.practice <> '" + string(vulnerability.PracticeCompliance) + "'")
	const none = "'" + zeroAssetID + "'::uuid"
	return `
		WITH live AS MATERIALIZED (
			SELECT a.id AS asset_id, ` + assetHasResponsibleOwnerSQL("a.id") + ` AS owned FROM assets a WHERE ` + assets.sql() + `
		), counts AS MATERIALIZED (
			SELECT s.asset_id, s.priority_class, SUM(s.finding_count) AS open_count,
				COALESCE(SUM(s.finding_count) FILTER (WHERE s.sla_state = 'breached'), 0) AS overdue,
				COALESCE(SUM(s.finding_count) FILTER (WHERE s.sla_state = 'none'), 0) AS no_deadline,
				COALESCE(SUM(s.finding_count) FILTER (WHERE s.reachable), 0) AS reachable,
				COALESCE(SUM(s.finding_count) FILTER (WHERE s.kev), 0) AS kev,
				COALESCE(SUM(s.finding_count) FILTER (WHERE ` + vulnerability.InformationalSQL("s.severity", "s.priority_class") + `), 0) AS informational
			FROM dash_asset_state s WHERE ` + facts.sql() + ` GROUP BY 1, 2
		), first_seen AS MATERIALIZED (
			SELECT COALESCE(f.asset_id, ` + none + `) AS asset_id, COALESCE(f.priority_class, 'none') AS priority_class,
				MIN(COALESCE(f.first_detected_at, f.created_at)) AS at
			FROM findings f WHERE ` + findings.sql() + ` GROUP BY 1, 2
		), subjects AS (
			SELECT v.kind, ` + none + ` AS id FROM (VALUES ('organization'), ('no_business_service'), ('no_business_unit')) v (kind)
			UNION ALL SELECT 'business_service', id FROM business_services WHERE tenant_id = $1
			UNION ALL SELECT 'business_unit', id FROM business_units WHERE tenant_id = $1
		), members AS MATERIALIZED (
			SELECT DISTINCT 'business_service' AS kind, m.service_id AS id, m.asset_id
			FROM business_service_assets m JOIN business_services b ON b.id = m.service_id AND b.tenant_id = $1
			WHERE m.tenant_id = $1
			UNION ALL
			SELECT DISTINCT 'business_unit', m.business_unit_id, m.asset_id
			FROM business_unit_members m JOIN business_units b ON b.id = m.business_unit_id AND b.tenant_id = $1
			WHERE m.tenant_id = $1
		), counted AS MATERIALIZED (
			SELECT asset_id FROM live UNION SELECT asset_id FROM counts
		), parts AS MATERIALIZED (
			SELECT kind, id, asset_id FROM members
			UNION ALL SELECT 'organization', ` + none + `, asset_id FROM counted
			UNION ALL SELECT 'no_business_service', ` + none + `, c.asset_id FROM counted c
				WHERE NOT EXISTS (SELECT 1 FROM members m WHERE m.kind = 'business_service' AND m.asset_id = c.asset_id)
			UNION ALL SELECT 'no_business_unit', ` + none + `, c.asset_id FROM counted c
				WHERE NOT EXISTS (SELECT 1 FROM members m WHERE m.kind = 'business_unit' AND m.asset_id = c.asset_id)
		), found AS (
			SELECT p.kind, p.id, c.priority_class, SUM(c.open_count) AS open_count, SUM(c.overdue) AS overdue,
				SUM(c.no_deadline) AS no_deadline, SUM(c.reachable) AS reachable, SUM(c.kev) AS kev, SUM(c.informational) AS informational, MIN(o.at) AS oldest
			FROM parts p
			JOIN counts c ON c.asset_id = p.asset_id
			LEFT JOIN first_seen o ON o.asset_id = c.asset_id AND o.priority_class = c.priority_class
			GROUP BY 1, 2, 3
		), sizes AS (
			SELECT p.kind, p.id, COUNT(*) AS assets, COUNT(*) FILTER (WHERE l.owned) AS owned
			FROM parts p JOIN live l ON l.asset_id = p.asset_id GROUP BY 1, 2
		)
		INSERT INTO dash_open_day (tenant_id, day, subject_kind, subject_id, priority_class, open_count, overdue, no_deadline,
			reachable, kev, oldest_open_days, assets, assets_with_owner, taken_at, informational)
		SELECT t.id, $2::date, s.kind, s.id, k.class, COALESCE(f.open_count, 0), COALESCE(f.overdue, 0), COALESCE(f.no_deadline, 0),
			COALESCE(f.reachable, 0), COALESCE(f.kev, 0),
			GREATEST(FLOOR(EXTRACT(EPOCH FROM ($3::timestamptz - f.oldest)) / 86400)::integer, CASE WHEN f.oldest IS NOT NULL THEN 0 END),
			COALESCE(n.assets, 0), COALESCE(n.owned, 0), $3::timestamptz, COALESCE(f.informational, 0)
		FROM tenants t
		CROSS JOIN subjects s
		CROSS JOIN unnest($4::text[]) AS k (class)
		LEFT JOIN found f ON f.kind = s.kind AND f.id = s.id AND f.priority_class = k.class
		LEFT JOIN sizes n ON n.kind = s.kind AND n.id = s.id
		WHERE t.id = $1`
}
