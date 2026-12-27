package postgres

import (
	"context"
	"database/sql"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Two findings that become one leave the days that were counted as they were
// (docs/specs/figures-agree.md, "When two findings become one"): the survivor
// and the retired row together count as open on a day exactly when one of the
// two did, no merge fails because of the periods, and a finding that a check
// had seen does not disappear behind the other's hold.
func TestMergedFindingsKeepTheirDays_DB(t *testing.T) {
	db := testdb.InZone(t, "UTC")
	ctx := context.Background()
	exec := func(t *testing.T, q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	text := func(t *testing.T, q string, args ...any) string {
		t.Helper()
		var s sql.NullString
		if err := db.QueryRowContext(ctx, q, args...).Scan(&s); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return s.String
	}

	// Days ago; 0 = not set, and as the end of a period: it lasts.
	type period struct {
		kind        string
		from, until int
	}
	type side struct {
		status       string
		held         bool
		found, close int
		periods      []period
	}
	for _, tc := range []struct {
		name            string
		survivor, loser side
		status          string // of the survivor after the merge
		held            bool
		change          int // of the open count, today
	}{
		{"the survivor was open while the loser was closed",
			side{status: "confirmed", found: 60}, side{status: "confirmed", found: 50, periods: []period{{"closed", 30, 10}}},
			"confirmed", false, -1},
		{"the loser was open while the survivor was closed",
			side{status: "confirmed", found: 60, periods: []period{{"closed", 30, 10}}}, side{status: "confirmed", found: 50},
			"confirmed", false, -1},
		{"both are held",
			side{status: "new", held: true, found: 60, periods: []period{{"held", 9, 0}}},
			side{status: "new", held: true, found: 50, periods: []period{{"held", 5, 0}}},
			"new", true, 0},
		{"the loser was found first and had been closed",
			side{status: "confirmed", found: 15}, side{status: "confirmed", found: 60, periods: []period{{"closed", 40, 20}}},
			"confirmed", false, -1},
		{"the loser was found first and stays closed",
			side{status: "confirmed", found: 15}, side{status: "resolved", found: 60, close: 40},
			"confirmed", false, 0},
		{"the survivor is closed, the loser open",
			side{status: "resolved", found: 60, close: 30}, side{status: "confirmed", found: 50},
			"confirmed", false, 0},
		{"the survivor is open, the loser accepted long ago",
			side{status: "confirmed", found: 60}, side{status: "accepted", found: 50, close: 30},
			"accepted", false, -1},
		{"both are closed, the loser later and accepted",
			side{status: "resolved", found: 60, close: 30}, side{status: "accepted", found: 50, close: 10},
			"accepted", false, 0},
		{"the survivor is held for a reason that stands, nobody has looked at the loser yet",
			side{status: "new", held: true, found: 60, periods: []period{{"held", 9, 0}}}, side{status: "new", found: 50},
			"new", false, 0},
		{"the survivor was held since it was found, the loser is open and older",
			side{status: "new", held: true, found: 20}, side{status: "new", found: 50},
			"new", false, 0},
		{"the survivor is open, the loser further along and held",
			side{status: "new", found: 60}, side{status: "in_progress", held: true, found: 50, periods: []period{{"held", 9, 0}}},
			"in_progress", false, 0},
		{"the survivor is closed, the loser held",
			side{status: "resolved", found: 60, close: 30},
			side{status: "new", held: true, found: 50, periods: []period{{"held", 9, 0}}},
			"new", true, 0},
		{"the survivor is held, the loser accepted",
			side{status: "new", held: true, found: 60, periods: []period{{"held", 9, 0}}}, side{status: "accepted", found: 50, close: 30},
			"accepted", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tenant := shared.NewID().String()
			exec(t, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'merged days', $2)`, tenant, "md-"+tenant)
			t.Cleanup(func() { _, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, tenant) })
			add := func(s side) string {
				id := shared.NewID().String()
				state := "unchecked"
				if s.held {
					state = "held"
				}
				exec(t, `INSERT INTO findings (id, tenant_id, source, tool_name, message, severity, fingerprint, status, priority_class,
						sla_status, verification_state, first_detected_at, created_at, resolved_at)
					VALUES ($1, $2, 'dast', 'test', 'msg', 'high', $1::uuid::text, $3, 'P1', 'on_track', $4,
						now() - make_interval(days => $5), now() - make_interval(days => $5), now() - make_interval(days => NULLIF($6::int, 0)))`,
					id, tenant, s.status, state, s.found, s.close)
				for _, p := range s.periods {
					exec(t, `INSERT INTO finding_open_gaps (tenant_id, finding_id, kind, gap_from, gap_until)
						VALUES ($1, $2, $3, now() - make_interval(days => $4), now() - make_interval(days => NULLIF($5::int, 0)))`,
						tenant, id, p.kind, p.from, p.until)
				}
				return id
			}
			survivor, loser := add(tc.survivor), add(tc.loser)
			// What was found and how many were open at the end of every past day.
			// One held since it was found is not read as found before its release.
			foundToo := !tc.survivor.held || tc.survivor.periods != nil
			past := func() string {
				t.Helper()
				exec(t, `SELECT * FROM dash_process_dirty($1, 100)`, tenant)
				return text(t, `SELECT json_agg(json_build_array(now()::date - day, CASE WHEN $2 THEN opened END, open) ORDER BY day)::text FROM (
					SELECT day, sum(opened) AS opened, sum(net_open_delta) AS net, sum(sum(net_open_delta)) OVER (ORDER BY day) AS open
					FROM dash_asset_day WHERE tenant_id = $1 GROUP BY day) d
					WHERE day < now()::date AND (($2 AND opened <> 0) OR net <> 0)`, tenant, foundToo)
			}
			openNow := func() int {
				t.Helper()
				var n, sum int
				if err := db.QueryRowContext(ctx, `SELECT
						(SELECT count(*) FROM findings WHERE tenant_id = $1 AND is_open_finding_status(status) AND verification_state <> 'held'),
						(SELECT COALESCE(sum(net_open_delta), 0) FROM dash_asset_day WHERE tenant_id = $1)`, tenant).Scan(&n, &sum); err != nil {
					t.Fatal(err)
				}
				if n != sum {
					t.Errorf("%d open, the days add up to %d", n, sum)
				}
				return n
			}
			before := past()
			open := openNow()
			periods := `SELECT COALESCE(json_agg(json_build_array(kind, gap_from, gap_until) ORDER BY id), '[]')::text FROM finding_open_gaps
				WHERE finding_id = $1 AND gap_until IS NOT NULL`
			kept := text(t, periods, loser)

			pdb := &DB{DB: db}
			if err := pdb.Transaction(ctx, func(tx *sql.Tx) error {
				return mergeFindingInto(ctx, tx, tenant, survivor, loser, causeAssetMerge)
			}); err != nil {
				t.Fatalf("merge: %v", err)
			}

			if after := past(); after != before {
				t.Errorf("the past days changed\nbefore %s\nafter  %s", before, after)
			}
			if got := openNow() - open; got != tc.change {
				t.Errorf("the open count changed by %d, want %d", got, tc.change)
			}
			want := tc.status + " not held"
			if tc.held {
				want = tc.status + " held"
			}
			if got := text(t, `SELECT status || CASE WHEN `+heldNowSQL+` THEN ' held' ELSE ' not held' END FROM findings WHERE id = $1`, survivor); got != want {
				t.Errorf("survivor is %q, want %q", got, want)
			}
			// No list of held findings shows a survivor that is not.
			if got := text(t, `SELECT verification_state FROM findings WHERE id = $1`, survivor); (got == "held") != tc.held {
				t.Errorf("survivor is marked %q", got)
			}
			// The timeline says when the merge ended a hold or brought one along.
			wantHold := ""
			switch was, open := tc.survivor.held, tc.status == "new" || tc.status == "confirmed" || tc.status == "in_progress"; {
			case was && open && !tc.held:
				wantHold = "ended"
			case !was && tc.held:
				wantHold = "taken_over"
			}
			if got := text(t, `SELECT changes->>'hold' FROM finding_activities WHERE finding_id = $1 AND activity_type = 'duplicate_marked'`, survivor); got != wantHold {
				t.Errorf("the timeline says %q about the hold, want %q", got, wantHold)
			}
			if !tc.loser.held {
				if got := text(t, periods, loser); got != kept {
					t.Errorf("the retired row's periods changed from %s to %s", kept, got)
				}
			}
			if got := text(t, `SELECT count(*)::text FROM finding_open_gaps WHERE finding_id = $1 AND gap_until IS NULL`, loser); got != "0" {
				t.Errorf("the retired row still has %s lasting period", got)
			}
		})
	}
}

// A survivor that takes over a risk acceptance keeps what was decided: its end
// and who approved it. Its close today is not a fix: no figure of the time to
// fix or of the deadlines counts it.
func TestMergeTakesOverAnAcceptance_DB(t *testing.T) {
	db := testdb.InZone(t, "UTC")
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	tenantID, user := shared.NewID(), shared.NewID().String()
	tenant := tenantID.String()
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'merged acceptance', $2)`, tenant, "ma-"+tenant)
	exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'approver')`, user, user+"@example.com")
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, tenant)
		_, _ = db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, user)
	})
	add := func(status string, found int) string {
		id := shared.NewID().String()
		exec(`INSERT INTO findings (id, tenant_id, source, tool_name, message, severity, fingerprint, status, priority_class,
				sla_status, sla_deadline, first_detected_at, created_at)
			VALUES ($1, $2, 'dast', 'test', 'msg', 'critical', $1::uuid::text, $3, 'P1', 'on_track', now() + interval '5 days',
				now() - make_interval(days => $4), now() - make_interval(days => $4))`, id, tenant, status, found)
		return id
	}
	survivor, loser := add("confirmed", 60), add("accepted", 50)
	exec(`UPDATE findings SET resolved_at = now() - interval '30 days', resolved_by = $2, acceptance_expires_at = date_trunc('day', now()) + interval '40 days' WHERE id = $1`, loser, user)
	exec(`INSERT INTO finding_status_approvals (tenant_id, finding_id, requested_status, requested_by, approved_by, approved_at, status, justification)
		VALUES ($1, $2, 'accepted', $3, $3, now() - interval '30 days', 'approved', 'behind a gateway')`, tenant, loser, user)

	pdb := &DB{DB: db}
	if err := pdb.Transaction(ctx, func(tx *sql.Tx) error {
		return mergeFindingInto(ctx, tx, tenant, survivor, loser, causeAssetMerge)
	}); err != nil {
		t.Fatalf("merge: %v", err)
	}
	var today, end, by, approval bool
	if err := db.QueryRowContext(ctx, `SELECT f.status = 'accepted' AND f.resolved_at::date = now()::date,
			f.acceptance_expires_at = date_trunc('day', now()) + interval '40 days', f.resolved_by = $2,
			EXISTS (SELECT 1 FROM finding_status_approvals a WHERE a.finding_id = f.id AND a.approved_by = $2 AND a.status = 'approved'
				AND a.approved_at < now() - interval '29 days')
		FROM findings f WHERE f.id = $1`, survivor, user).Scan(&today, &end, &by, &approval); err != nil {
		t.Fatal(err)
	}
	if !today || !end || !by || !approval {
		t.Errorf("accepted and closed today %v, own end %v, who decided %v, approval with its date %v; want all", today, end, by, approval)
	}

	exec(`SELECT * FROM dash_process_dirty($1, 100)`, tenant)
	var fixed, inTime, hours int
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(sum(fixed), 0), COALESCE(sum(fixed_within_sla), 0),
			COALESCE(sum((SELECT sum(h) FROM unnest(fix_hours_hist) h)), 0) FROM dash_asset_day WHERE tenant_id = $1`, tenant).Scan(&fixed, &inTime, &hours); err != nil {
		t.Fatal(err)
	}
	if fixed != 0 || inTime != 0 || hours != 0 {
		t.Errorf("daily facts: %d fixed, %d within the deadline, %d fix times; want none", fixed, inTime, hours)
	}
	dash := NewDashboardRepository(db)
	mttr, err := dash.GetMTTRMetrics(ctx, tenantID, nil, 90)
	if err != nil || len(mttr) != 0 {
		t.Errorf("mean time to fix %v, %v; want none", mttr, err)
	}
	s, err := dash.GetExecutiveSummary(ctx, tenantID, nil, nil, 30)
	if err != nil {
		t.Fatal(err)
	}
	if s.FindingsResolved != 0 || s.P1Resolved != 0 || s.MTTRCriticalSample != 0 {
		t.Errorf("executive summary: %d fixed, %d of them P1, %d fix times; want none", s.FindingsResolved, s.P1Resolved, s.MTTRCriticalSample)
	}
}
