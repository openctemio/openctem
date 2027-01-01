package controller

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/sqlday"
)

// RiskSnapshotController computes daily risk snapshots for all tenants.
// Runs every 6 hours, but only inserts one row per tenant per day (UPSERT).
//
// RFC-005 Gap 4: Risk Trend / Outcome Metrics.
type RiskSnapshotController struct {
	db     *sql.DB
	logger *logger.Logger
	now    func() time.Time
}

// NewRiskSnapshotController creates a new controller.
func NewRiskSnapshotController(db *sql.DB, log *logger.Logger) *RiskSnapshotController {
	return &RiskSnapshotController{db: db, logger: log, now: time.Now}
}

// Name returns the controller name.
func (c *RiskSnapshotController) Name() string { return "risk-snapshot" }

// Interval returns 6 hours (computes at most once per day per tenant via UPSERT).
func (c *RiskSnapshotController) Interval() time.Duration { return 6 * time.Hour }

// Exclusive: one replica computes the snapshots (controller lease). The
// statement scans assets and findings of every tenant; the per-day unique
// key (tenant_id, snapshot_date) already keeps a second run from adding
// rows, so the lease only spares the database the repeated full scans.
func (c *RiskSnapshotController) Exclusive() bool { return true }

// currentFiguresOnly leaves out what no current dashboard figure counts:
// compliance findings and findings on private program assets. A finding without an
// asset stays.
const currentFiguresOnly = ` AND practice <> '` + string(vulnerability.PracticeCompliance) + `'
				AND NOT EXISTS (SELECT 1 FROM assets pa WHERE pa.tenant_id = findings.tenant_id AND pa.id = findings.asset_id AND pa.program_only)`

// Reconcile computes and persists risk snapshots for all tenants.
// Uses pre-aggregated CTEs with GROUP BY tenant_id for O(1) queries regardless of tenant count.
func (c *RiskSnapshotController) Reconcile(ctx context.Context) (int, error) {
	// One UTC day for the row and for what it counts: neither the zone of this
	// process nor the zone of the database session may choose the day.
	today := c.now().UTC().Format(time.DateOnly)

	// Pre-aggregate all metrics with GROUP BY tenant_id, then JOIN to tenants.
	// This executes a fixed number of table scans regardless of tenant count.
	// Open and remediated use the one shared definition: a disposition
	// (false positive, accepted, duplicate) or an obsolete closure (asset
	// retired, source removed, rule changed) is neither closed today as a fix
	// nor part of MTTR.
	// Open here is open on every current figure (docs/specs/figures-agree.md):
	// a held finding is not counted until it is checked. A stored day never
	// changes; open_rule says which rule wrote it.
	openSQL := "(" + vulnerability.OpenStatusSQL("status") + " AND " + vulnerability.NotHeldSQL("verification_state") + ")"
	fixedSQL := vulnerability.RemediatedSQL("")
	query := `
		WITH asset_metrics AS (
			SELECT tenant_id,
				COALESCE(AVG(risk_score) FILTER(WHERE risk_score > 0), 0) AS avg_risk,
				COALESCE(MAX(risk_score), 0) AS max_risk,
				CASE WHEN COUNT(*) = 0 THEN 0
					ELSE COUNT(*) FILTER(WHERE EXISTS (SELECT 1 FROM asset_owners ao WHERE ao.asset_id = assets.id)) * 100.0 / COUNT(*)
				END AS ownership_pct,
				MIN(risk_version) AS risk_version
			FROM assets WHERE deleted_at IS NULL AND NOT out_of_scope_hides(out_of_scope_kind) GROUP BY tenant_id
		),
		finding_metrics AS (
			SELECT tenant_id,
				COUNT(*) FILTER(WHERE ` + openSQL + `) AS open_count,
				COUNT(*) FILTER(WHERE ` + openSQL + ` AND ` + vulnerability.WorkSQL("severity", "priority_class") + `) AS work_count,
				COUNT(*) FILTER(WHERE ` + fixedSQL + ` AND resolved_at >= ` + utcMidnight(0) + ` AND resolved_at < ` + utcMidnight(1) + `) AS closed_today,
				COUNT(*) FILTER(WHERE priority_class = 'P0' AND ` + openSQL + `) AS p0,
				COUNT(*) FILTER(WHERE priority_class = 'P1' AND ` + openSQL + `) AS p1,
				COUNT(*) FILTER(WHERE priority_class = 'P2' AND ` + openSQL + `) AS p2,
				COUNT(*) FILTER(WHERE priority_class = 'P3' AND ` + openSQL + `) AS p3,
				-- No open finding has a deadline: there is no figure (NULL), not 100.
				COUNT(*) FILTER(WHERE NOT ` + vulnerability.PastDueSQL("") + ` AND sla_deadline IS NOT NULL AND ` + openSQL + `)
					* 100.0 / NULLIF(COUNT(*) FILTER(WHERE sla_deadline IS NOT NULL AND ` + openSQL + `), 0) AS sla_pct,
				MIN(priority_version) FILTER(WHERE ` + openSQL + `) AS priority_version
			FROM findings WHERE NOT branch_only AND NOT asset_out_of_scope` + currentFiguresOnly + ` GROUP BY tenant_id
		),
		mttr_metrics AS (
			SELECT tenant_id,
				AVG(EXTRACT(epoch FROM resolved_at - first_detected_at)/3600) FILTER(WHERE severity = 'critical') AS mttr_c,
				AVG(EXTRACT(epoch FROM resolved_at - first_detected_at)/3600) FILTER(WHERE severity = 'high') AS mttr_h,
				AVG(EXTRACT(epoch FROM resolved_at - first_detected_at)/3600) FILTER(WHERE severity = 'medium') AS mttr_m,
				AVG(EXTRACT(epoch FROM resolved_at - first_detected_at)/3600) FILTER(WHERE severity = 'low') AS mttr_l
			FROM findings
			WHERE ` + fixedSQL + ` AND resolved_at >= ` + utcMidnight(-30) + ` AND NOT branch_only AND NOT asset_out_of_scope` + currentFiguresOnly + `
			GROUP BY tenant_id
		),
		exposure_metrics AS (
			SELECT tenant_id, COUNT(*) AS active_count
			FROM exposure_events e WHERE e.state IN ('active', 'in_progress')
			  -- exposures of a soft-deleted asset are history, not active work
			  AND NOT EXISTS (SELECT 1 FROM assets d WHERE d.id = e.asset_id AND d.deleted_at IS NOT NULL)
			GROUP BY tenant_id
		)
		INSERT INTO risk_snapshots (
			tenant_id, snapshot_date,
			risk_score_avg, risk_score_max,
			findings_open, findings_closed_today,
			exposures_active, sla_compliance_pct,
			mttr_critical_hours, mttr_high_hours, mttr_medium_hours, mttr_low_hours,
			p0_open, p1_open, p2_open, p3_open,
			asset_ownership_pct, risk_version, priority_version, open_rule, created_at,
			findings_open_work
		)
		SELECT
			t.id, $1::date,
			COALESCE(a.avg_risk, 0), COALESCE(a.max_risk, 0),
			COALESCE(f.open_count, 0), COALESCE(f.closed_today, 0),
			COALESCE(e.active_count, 0), f.sla_pct,
			m.mttr_c, m.mttr_h, m.mttr_m, m.mttr_l,
			COALESCE(f.p0, 0), COALESCE(f.p1, 0), COALESCE(f.p2, 0), COALESCE(f.p3, 0),
			COALESCE(a.ownership_pct, 0), a.risk_version, f.priority_version, ` + strconv.Itoa(dashboard.OpenRuleCurrent) + `, NOW(),
			COALESCE(f.work_count, 0)
		FROM tenants t
		LEFT JOIN asset_metrics a ON a.tenant_id = t.id
		LEFT JOIN finding_metrics f ON f.tenant_id = t.id
		LEFT JOIN mttr_metrics m ON m.tenant_id = t.id
		LEFT JOIN exposure_metrics e ON e.tenant_id = t.id
		-- Lock each tenant row against deletion while it is inserted for: a
		-- tenant deleted after the statement's snapshot is then skipped
		-- (READ COMMITTED re-check) instead of failing the whole batch on the
		-- risk_snapshots tenant foreign key.
		FOR KEY SHARE OF t
		ON CONFLICT (tenant_id, snapshot_date)
		DO UPDATE SET
			risk_score_avg = EXCLUDED.risk_score_avg,
			risk_score_max = EXCLUDED.risk_score_max,
			findings_open = EXCLUDED.findings_open,
			findings_closed_today = EXCLUDED.findings_closed_today,
			exposures_active = EXCLUDED.exposures_active,
			sla_compliance_pct = EXCLUDED.sla_compliance_pct,
			mttr_critical_hours = EXCLUDED.mttr_critical_hours,
			mttr_high_hours = EXCLUDED.mttr_high_hours,
			mttr_medium_hours = EXCLUDED.mttr_medium_hours,
			mttr_low_hours = EXCLUDED.mttr_low_hours,
			p0_open = EXCLUDED.p0_open,
			p1_open = EXCLUDED.p1_open,
			p2_open = EXCLUDED.p2_open,
			p3_open = EXCLUDED.p3_open,
			asset_ownership_pct = EXCLUDED.asset_ownership_pct,
			risk_version = EXCLUDED.risk_version,
			priority_version = EXCLUDED.priority_version,
			open_rule = EXCLUDED.open_rule,
			findings_open_work = EXCLUDED.findings_open_work,
			work_recounted_at = NULL
	`

	result, err := c.db.ExecContext(ctx, query, today)
	if err != nil {
		return 0, fmt.Errorf("risk snapshot: %w", err)
	}

	rows, _ := result.RowsAffected()
	if rows > 0 {
		c.logger.Info("risk snapshots computed", "tenants", rows, "date", today)
	}
	return int(rows), nil
}

// utcMidnight is the UTC midnight, as a timestamptz, that starts the day
// offset days from the snapshot's day ($1).
func utcMidnight(offset int) string {
	return sqlday.Start(fmt.Sprintf("$1::date + (%d)", offset))
}
