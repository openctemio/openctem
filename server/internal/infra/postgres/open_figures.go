package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// openFigureColumns are the columns of vulnerability.OpenFigures, and the
// unclassified-or-P3 part of the work, over a read of open findings. Every
// surface that says the open count selects these, so the figures cannot drift
// apart. The scan in GetOpenFigures
// names the same fields in the same order.
func openFigureColumns() string {
	var (
		inScope = "NOT asset_out_of_scope"
		notHeld = inScope + " AND " + vulnerability.NotHeldSQL("verification_state")
		work    = notHeld + " AND " + vulnerability.WorkSQL("severity", "priority_class")
		info    = notHeld + " AND " + vulnerability.InformationalSQL("severity", "priority_class")
		overdue = " AND sla_status IN ('exceeded','overdue')"
	)
	count := func(where string) string { return "COUNT(*) FILTER (WHERE " + where + ")" }
	return count(work) + ", " +
		count(info) + ", " +
		count(inScope+" AND NOT "+vulnerability.NotHeldSQL("verification_state")) + ", " +
		count(work+" AND observation_state = '"+string(vulnerability.ObservationStale)+"'") + ", " +
		count(work+overdue) + ", " +
		count(info+overdue) + ", " +
		count(work+" AND COALESCE(priority_class, 'P3') = 'P3'")
}

// openFiguresQuery is the count of GetOpenFigures with its values. Every rule
// of what the reader sees is in this text or these values: the data scope,
// campaign membership, private programs, out of scope and what is kept from AI.
func openFiguresQuery(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, aiTLPs []string) (string, []any) {
	inScope, scopeArgs := dashboardScope(scope, 2)
	args := append([]any{tenantID.String()}, scopeArgs...)
	var kept string
	if aiTLPs != nil {
		args = append(args, pq.StringArray(aiTLPs))
		kept = ` AND ` + vulnerability.PentestAITLPSQL(fmt.Sprintf("$%d", len(args)))
	}
	//nolint:gosec // G202: fixed fragments, values bound
	return `SELECT ` + openFigureColumns() + `,
			COUNT(*) FILTER (WHERE asset_out_of_scope AND ` + vulnerability.NotHeldSQL("verification_state") + `)
		FROM findings
		WHERE tenant_id = $1 AND NOT branch_only` + findingExcl(ctx, "asset_id") + ` AND ` + inScope("asset_id") + ` AND ` + vulnerability.OpenStatusSQL("status") + kept, args
}

// GetOpenFigures counts the open findings of the tenant, or of the assets in a
// restricted scope: the block the assistant's tools give beside their own
// figures. aiTLPs is set when the figures go to an AI model: as in every
// count it is given, the findings of campaigns kept from AI are left out
// (PentestAITLPSQL). Nil counts for a person.
func (r *DashboardRepository) GetOpenFigures(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, aiTLPs []string) (*vulnerability.OpenFigures, error) {
	query, args := openFiguresQuery(ctx, tenantID, scope, aiTLPs)
	return r.readOpenFigures(ctx, tenantID, query, args)
}

func (r *DashboardRepository) readOpenFigures(ctx context.Context, tenantID shared.ID, query string, args []any) (*vulnerability.OpenFigures, error) {
	o := &vulnerability.OpenFigures{}
	var p3Work int
	// openFigureColumns, then the out-of-scope count.
	if err := r.db.QueryRowContext(ctx, query, args...).Scan(&o.Work, &o.Informational, &o.Held,
		&o.NotSeenLately, &o.Overdue, &o.InformationalOverdue, &p3Work, &o.OutOfScope); err != nil {
		return nil, fmt.Errorf("open findings figures: %w", err)
	}
	if err := r.openCountingChange(ctx, tenantID, o); err != nil {
		return nil, err
	}
	return o, nil
}

// openCountingChange says since when the organization is counted this way.
func (r *DashboardRepository) openCountingChange(ctx context.Context, tenantID shared.ID, o *vulnerability.OpenFigures) error {
	o.Rule = vulnerability.OpenRule
	var since sql.NullTime
	err := r.db.QueryRowContext(ctx, `SELECT (SELECT open_counted_since FROM dash_fact_status WHERE tenant_id = $1)`,
		tenantID.String()).Scan(&since)
	if err != nil {
		return fmt.Errorf("open findings counting change: %w", err)
	}
	if since.Valid {
		t := since.Time.UTC()
		o.CountedThisWaySince = &t
		if o.Informational > 0 && time.Since(t) <= vulnerability.OpenChangeSaidFor {
			o.Before = &vulnerability.OpenBefore{Total: o.Work + o.Informational}
		}
	}
	return nil
}
