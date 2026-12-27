package controller

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// One fixed set of findings gives one open count, one net change and one crown
// jewel figure on the dashboard, the executive summary and the stored day the
// program health chart draws (docs/specs/figures-agree.md).
func TestFiguresAgree_DB(t *testing.T) {
	db := testdb.InZone(t, "UTC")
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	tenant, other, member := shared.NewID(), shared.NewID(), shared.NewID()
	for _, id := range []shared.ID{tenant, other} {
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'figures agree', $2)`, id.String(), "fa-"+id.String())
	}
	exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'member')`, member.String(), member.String()+"@example.com")
	t.Cleanup(func() {
		for _, id := range []shared.ID{tenant, other} {
			_, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, id.String())
		}
		_, _ = db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, member.String())
	})
	asset := func(of shared.ID, criticality string, jewel, program bool) string {
		id := shared.NewID().String()
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type, criticality, is_crown_jewel, program_only)
		      VALUES ($1, $2, $3, 'host', $4, $5, $6)`, id, of.String(), "fa-"+id, criticality, jewel, program)
		return id
	}
	jewel := asset(tenant, "high", true, false)
	critical := asset(tenant, "critical", false, false) // critical, not marked as a crown jewel
	program := asset(tenant, "medium", false, true)
	foreign := asset(other, "high", true, false)

	type row struct {
		asset                    any
		status, practice, verify string
		detected, left           string // days ago; left "" = still there
	}
	add := func(of shared.ID, r row) {
		t.Helper()
		id := shared.NewID().String()
		var left any
		if r.left != "" {
			left = r.left
		}
		exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status,
				priority_class, sla_status, practice, verification_state, first_detected_at, created_at, resolved_at)
			VALUES ($1, $2, $3, 'dast', 'test', 'msg', 'high', $4, $5, 'P1', 'on_track', $6, $7,
				now() - $8::interval, now() - $8::interval, now() - $9::interval)`,
			id, of.String(), r.asset, id, r.status, r.practice, r.verify, r.detected, left)
	}
	for _, r := range []row{
		{jewel, "confirmed", "other", "unchecked", "60 days", ""},
		{critical, "confirmed", "other", "verified", "60 days", ""},
		{nil, "confirmed", "other", "unchecked", "60 days", ""},
		{jewel, "new", "other", "unchecked", "5 days", ""},
		// Left the open count: one fixed, one accepted, one false alarm.
		{jewel, "resolved", "other", "unchecked", "60 days", "4 days"},
		{jewel, "accepted", "other", "unchecked", "60 days", "4 days"},
		{critical, "false_positive", "other", "unchecked", "60 days", "4 days"},
		// Never counted as open: held, a benchmark check, a private program's asset.
		{jewel, "new", "other", "held", "5 days", ""},
		{critical, "confirmed", "compliance", "unchecked", "60 days", ""},
		{program, "confirmed", "other", "unchecked", "60 days", ""},
	} {
		add(tenant, r)
	}
	add(other, row{foreign, "confirmed", "other", "unchecked", "5 days", ""})
	exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		member.String(), tenant.String(), jewel)
	// A day stored before this rule: its count stays as it was written.
	exec(`INSERT INTO risk_snapshots (tenant_id, snapshot_date, findings_open) VALUES ($1, (now() AT TIME ZONE 'UTC')::date - 1, 7)`, tenant.String())
	for _, id := range []shared.ID{tenant, other} {
		exec(`SELECT * FROM dash_process_dirty($1, 100)`, id.String())
		exec(`INSERT INTO dash_fact_status (tenant_id, rebuilt_at) VALUES ($1, now())
		      ON CONFLICT (tenant_id) DO UPDATE SET rebuilt_at = now()`, id.String())
	}
	if _, err := NewRiskSnapshotController(db, logger.NewNop()).Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	facts, dash := postgres.NewDashboardWidgetRepository(&postgres.DB{DB: db}), postgres.NewDashboardRepository(db)
	const days = 30
	now := time.Now().UTC()
	for _, tc := range []struct {
		name                      string
		tenant                    shared.ID
		scope                     *shared.DataScope
		open, net, jewels, marked int
		stored                    bool
	}{
		// 4 open; 1 found, 3 left: 2 fewer open, though only 1 was fixed.
		{"organization", tenant, nil, 4, -2, 1, 1, true},
		// The member sees one asset: 2 open; 1 found, 2 left.
		{"member of one asset", tenant, &shared.DataScope{TenantID: tenant, UserID: member}, 2, -1, 1, 1, false},
		{"another organization", other, nil, 1, 1, 1, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := dashboard.ReadScope{TenantID: tc.tenant, Assets: tc.scope}
			s, err := dash.GetExecutiveSummary(ctx, tc.tenant, tc.scope, tc.scope, days)
			if err != nil {
				t.Fatal(err)
			}
			rows, err := facts.CountOpen(ctx, read, dashboard.WidgetFilter{}, nil)
			if err != nil || len(rows) != 1 {
				t.Fatalf("count open %v: %v", rows, err)
			}
			if s.FindingsTotal != tc.open || int(rows[0].Count) != tc.open {
				t.Errorf("open: executive summary %d, dashboard %d, want %d", s.FindingsTotal, rows[0].Count, tc.open)
			}
			flow, err := facts.Days(ctx, read, dashboard.WidgetFilter{}, "", now.AddDate(0, 0, -(days-1)), now)
			if err != nil {
				t.Fatal(err)
			}
			net := 0
			for _, d := range flow {
				net += int(d.NetDelta)
			}
			if s.OpenChange == nil || *s.OpenChange != tc.net || net != tc.net {
				t.Errorf("net change: summary %s, dashboard %d, want %d", change(s.OpenChange), net, tc.net)
			}
			cj, err := facts.CrownJewels(ctx, read, []string{"P0", "P1"})
			if err != nil {
				t.Fatal(err)
			}
			if s.CrownJewelsAtRisk != tc.jewels || int(cj.Exposed) != tc.jewels {
				t.Errorf("crown jewels exposed: summary %d, dashboard %d, want %d", s.CrownJewelsAtRisk, cj.Exposed, tc.jewels)
			}
			if s.CrownJewelsDesignated != tc.marked || int(cj.Designated) != tc.marked {
				t.Errorf("crown jewels: summary %d, dashboard %d, want %d", s.CrownJewelsDesignated, cj.Designated, tc.marked)
			}
			if !tc.stored {
				return
			}
			trend, err := dash.GetRiskTrend(ctx, tc.tenant, days)
			if err != nil || len(trend) == 0 {
				t.Fatalf("trend %v: %v", trend, err)
			}
			if last := trend[len(trend)-1]; last.FindingsOpen != tc.open {
				t.Errorf("stored day: %d open, want %d", last.FindingsOpen, tc.open)
			}
		})
	}

	t.Run("an old day keeps its count and the first new day is marked", func(t *testing.T) {
		trend, err := dash.GetRiskTrend(ctx, tenant, days)
		if err != nil || len(trend) != 2 {
			t.Fatalf("trend %+v: %v", trend, err)
		}
		if trend[0].FindingsOpen != 7 || trend[0].OpenRuleChanged || !trend[1].OpenRuleChanged {
			t.Errorf("old day %+v, new day %+v", trend[0], trend[1])
		}
		// An organization whose days all follow one rule has nothing to mark.
		only, err := dash.GetRiskTrend(ctx, other, days)
		if err != nil || len(only) != 1 || only[0].OpenRuleChanged {
			t.Errorf("one rule: %+v, %v", only, err)
		}
	})

	t.Run("a released finding counts everywhere", func(t *testing.T) {
		exec(`UPDATE findings SET verification_state = 'verified' WHERE tenant_id = $1 AND verification_state = 'held'`, tenant.String())
		exec(`SELECT * FROM dash_process_dirty($1, 100)`, tenant.String())
		s, err := dash.GetExecutiveSummary(ctx, tenant, nil, nil, days)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := facts.CountOpen(ctx, dashboard.ReadScope{TenantID: tenant}, dashboard.WidgetFilter{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if s.FindingsTotal != 5 || rows[0].Count != 5 || s.OpenChange == nil || *s.OpenChange != -1 {
			t.Errorf("released: summary %d (%s), dashboard %d", s.FindingsTotal, change(s.OpenChange), rows[0].Count)
		}
	})

	t.Run("no change is claimed before the daily facts exist", func(t *testing.T) {
		exec(`UPDATE dash_fact_status SET rebuilt_at = NULL WHERE tenant_id = $1`, other.String())
		s, err := dash.GetExecutiveSummary(ctx, other, nil, nil, days)
		if err != nil || s.OpenChange != nil {
			t.Errorf("open change %s, %v", change(s.OpenChange), err)
		}
	})
}

// change words an open change that may be absent.
func change(v *int) string {
	if v == nil {
		return "absent"
	}
	return strconv.Itoa(*v)
}
