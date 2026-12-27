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
	add := func(of shared.ID, r row) string {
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
		return id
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

	t.Run("a change that reaches back before the record says since when it is complete", func(t *testing.T) {
		for _, tc := range []struct {
			age  string
			said bool
		}{{"3 days", true}, {"90 days", false}} {
			exec(`UPDATE dash_fact_status SET change_known_since = now() - $2::interval WHERE tenant_id = $1`, tenant.String(), tc.age)
			s, err := dash.GetExecutiveSummary(ctx, tenant, nil, nil, days)
			if err != nil || (s.OpenChangeKnownSince != nil) != tc.said {
				t.Errorf("recorded for %s: since %v, %v", tc.age, s.OpenChangeKnownSince, err)
			}
		}
		// An organization created later has every change, and another one's date is not its own.
		s, err := dash.GetExecutiveSummary(ctx, other, nil, nil, days)
		if err != nil || s.OpenChangeKnownSince != nil {
			t.Errorf("another organization: since %v, %v", s.OpenChangeKnownSince, err)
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

	// What happens to an old finding during the period: it moves the open count
	// and the net change by the same amount, on the day it happens.
	openBegan := func() int {
		s, err := dash.GetExecutiveSummary(ctx, tenant, nil, nil, days)
		if err != nil || s.OpenChange == nil {
			t.Fatalf("summary: open change %s, %v", change(s.OpenChange), err)
		}
		return s.FindingsTotal - *s.OpenChange
	}()
	reopen := `UPDATE findings SET status = 'confirmed', resolved_at = NULL WHERE id = $1`
	fix := `UPDATE findings SET status = 'resolved', resolved_at = now() WHERE id = $1`
	hold := `UPDATE findings SET verification_state = 'held' WHERE id = $1`
	release := `UPDATE findings SET verification_state = 'verified' WHERE id = $1`
	// The rest of the test happens in one day; this makes what is recorded so
	// far two days older.
	twoDaysLater := `UPDATE finding_open_gaps SET gap_from = gap_from - interval '2 days', gap_until = gap_until - interval '2 days' WHERE finding_id = $1`
	closedTwoDaysAgo := `UPDATE findings SET resolved_at = resolved_at - interval '2 days' WHERE id = $1`
	for _, tc := range []struct {
		name   string
		seed   row
		do     []string
		change int
		moves  [3]int // reopened, held, released
	}{
		{"an old closed finding is reopened", row{critical, "resolved", "other", "unchecked", "60 days", "40 days"}, []string{reopen}, 1, [3]int{1, 0, 0}},
		{"an old accepted finding is reopened", row{critical, "accepted", "other", "unchecked", "60 days", "40 days"}, []string{reopen}, 1, [3]int{1, 0, 0}},
		{"closed and reopened in the period", row{critical, "resolved", "other", "unchecked", "60 days", "3 days"}, []string{reopen}, 0, [3]int{1, 0, 0}},
		{"closed and reopened twice in the period", row{critical, "resolved", "other", "unchecked", "60 days", "9 days"},
			[]string{reopen, twoDaysLater, twoDaysLater, fix, closedTwoDaysAgo, reopen}, 0, [3]int{2, 0, 0}},
		{"reopened and closed again", row{critical, "resolved", "other", "unchecked", "60 days", "40 days"},
			[]string{reopen, twoDaysLater, fix}, 0, [3]int{1, 0, 0}},
		{"closed by mistake and reopened the same day", row{critical, "new", "other", "unchecked", "60 days", ""}, []string{fix, reopen}, 0, [3]int{}},
		{"an old held finding is released", row{critical, "new", "other", "held", "60 days", ""}, []string{release}, 1, [3]int{0, 0, 1}},
		{"an old open finding is held", row{critical, "new", "other", "unchecked", "60 days", ""}, []string{hold}, -1, [3]int{0, 1, 0}},
		{"held, then released", row{critical, "new", "other", "unchecked", "60 days", ""}, []string{hold, twoDaysLater, release}, 0, [3]int{0, 1, 1}},
		{"held, then closed", row{critical, "new", "other", "unchecked", "60 days", ""}, []string{hold, twoDaysLater, fix}, -1, [3]int{0, 1, 1}},
		{"held from the start, then closed", row{critical, "new", "other", "held", "60 days", ""}, []string{fix}, 0, [3]int{0, 0, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := add(tenant, tc.seed)
			read := func() (open, net int, moves [3]int) {
				t.Helper()
				exec(`SELECT * FROM dash_process_dirty($1, 100)`, tenant.String())
				s, err := dash.GetExecutiveSummary(ctx, tenant, nil, nil, days)
				if err != nil || s.OpenChange == nil {
					t.Fatalf("summary: open change %s, %v", change(s.OpenChange), err)
				}
				rows, err := facts.CountOpen(ctx, dashboard.ReadScope{TenantID: tenant}, dashboard.WidgetFilter{}, nil)
				if err != nil || int(rows[0].Count) != s.FindingsTotal {
					t.Fatalf("open: dashboard %+v, summary %d, %v", rows, s.FindingsTotal, err)
				}
				flow, err := facts.Days(ctx, dashboard.ReadScope{TenantID: tenant}, dashboard.WidgetFilter{}, "", now.AddDate(0, 0, -(days-1)), now)
				if err != nil {
					t.Fatal(err)
				}
				for _, d := range flow {
					net += int(d.NetDelta)
					moves[0] += int(d.Reopened)
					moves[1] += int(d.Held)
					moves[2] += int(d.Released)
				}
				if net != *s.OpenChange {
					t.Errorf("net change: dashboard %d, summary %d", net, *s.OpenChange)
				}
				return s.FindingsTotal, net, moves
			}
			_, _, back0 := read()
			for _, q := range tc.do {
				exec(q, id)
			}
			open1, net1, back1 := read()
			// Open when the period began: the seed is older than the period.
			began := 0
			if tc.seed.left != "40 days" && tc.seed.verify != "held" {
				began = 1
			}
			if got := open1 - net1 - openBegan; got != began {
				t.Errorf("open when the period began: %d more, want %d", got, began)
			}
			openBegan = open1 - net1
			nowOpen := 0
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM findings WHERE id = $1 AND is_open_finding_status(status) AND verification_state <> 'held'`, id).Scan(&nowOpen); err != nil {
				t.Fatal(err)
			}
			if moved := [3]int{back1[0] - back0[0], back1[1] - back0[1], back1[2] - back0[2]}; nowOpen-began != tc.change || moved != tc.moves {
				t.Errorf("change %+d, reopened, held, released %v; want %+d, %v", nowOpen-began, moved, tc.change, tc.moves)
			}
		})
	}

	t.Run("every way to come back is recorded, and goes with the finding", func(t *testing.T) {
		periods := func(id string) (n int) {
			t.Helper()
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM finding_open_gaps WHERE tenant_id = $1 AND finding_id = $2`, tenant.String(), id).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		// A duplicate whose original is deleted is open again: another trigger
		// sets its status, no statement names it.
		original := add(tenant, row{critical, "new", "other", "unchecked", "60 days", ""})
		copied := add(tenant, row{critical, "new", "other", "unchecked", "60 days", ""})
		exec(`UPDATE findings SET status = 'duplicate', duplicate_of = $2, resolved_at = now() WHERE id = $1`, copied, original)
		exec(`DELETE FROM findings WHERE id = $1`, original)
		if n := periods(copied); n != 1 {
			t.Errorf("the original was deleted: %d periods, want 1", n)
		}
		// An import that updates on conflict writes it like any other update.
		exec(`INSERT INTO findings (id, tenant_id, source, tool_name, message, severity, fingerprint, status)
			SELECT id, tenant_id, source, tool_name, message, severity, fingerprint, status FROM findings WHERE id = $1
			ON CONFLICT (id) DO UPDATE SET verification_state = 'held'`, copied)
		if n := periods(copied); n != 2 {
			t.Errorf("held by an import: %d periods, want 2", n)
		}
		// A lasting period left behind (a restore with triggers off) does not
		// refuse the hold.
		stale := add(tenant, row{critical, "new", "other", "unchecked", "60 days", ""})
		exec(`INSERT INTO finding_open_gaps (tenant_id, finding_id, kind, gap_from) VALUES ($1, $2, 'held', now() - interval '9 days')`, tenant.String(), stale)
		exec(`UPDATE findings SET verification_state = 'held' WHERE id = $1`, stale)
		var state string
		if err := db.QueryRowContext(ctx, `SELECT verification_state FROM findings WHERE id = $1`, stale).Scan(&state); err != nil || state != "held" || periods(stale) != 1 {
			t.Errorf("held with a period left behind: %q with %d periods, %v; want held with 1", state, periods(stale), err)
		}
		exec(`DELETE FROM findings WHERE id = $1`, copied)
		if n := periods(copied); n != 0 {
			t.Errorf("the finding is deleted, %d periods stay", n)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO finding_open_gaps (tenant_id, finding_id, kind, gap_from)
			SELECT $2, id, 'closed', now() FROM findings WHERE tenant_id = $1 LIMIT 1`, tenant.String(), other.String()); err == nil {
			t.Error("a period of another organization's finding was stored")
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
