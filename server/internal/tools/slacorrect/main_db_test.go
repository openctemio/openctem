package slacorrect

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func openDB(t *testing.T) *sql.DB {
	t.Helper()
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(context.Background()); err != nil {
		testdb.Skipf(t, "cannot reach DATABASE_URL: %v", err)
	}
	return db
}

func exec(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// restart runs one statement with the mark that lets a deadline move either way.
func restart(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SET LOCAL openctem.sla_restart = on`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

type org struct {
	id    shared.ID
	asset string
}

func seedOrg(t *testing.T, db *sql.DB) org {
	t.Helper()
	o := org{id: shared.NewID(), asset: shared.NewID().String()}
	tid := o.id.String()
	exec(t, db, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'sla correct', $2)`, tid, "sc-"+tid)
	t.Cleanup(func() { _, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, tid) })
	exec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'h.example.com', 'host')`, o.asset, tid)
	return o
}

// seeded is one finding as the fault left it: due at long, raised to P1 and
// pulled to short, then back to P2 with the short date kept.
type seeded struct {
	id          string
	long, short time.Time
}

type opt struct {
	confidence int
	// longIn and shortIn are the deadlines, from now.
	longIn, shortIn time.Duration
}

const day = 24 * time.Hour

func capped() opt { return opt{confidence: 60, longIn: 60 * day, shortIn: 7 * day} }

// overdue was due yesterday by the right date.
func overdue() opt { return opt{confidence: 60, longIn: -day, shortIn: -30 * day} }

func seedFinding(t *testing.T, db *sql.DB, o org, p opt) seeded {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	f := seeded{id: shared.NewID().String(), long: now.Add(p.longIn), short: now.Add(p.shortIn)}
	tid := o.id.String()
	exec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status,
		confidence, priority_class, sla_deadline)
		VALUES ($1::uuid, $2, $3, 'va', 'version-match', 'm', 'high', $1::text, 'new', $4, 'P2', $5)`,
		f.id, tid, o.asset, p.confidence, f.long)
	// The fault: a recompute stored P1 and the shorter deadline ...
	exec(t, db, `UPDATE findings SET priority_class = 'P1', sla_deadline = $3 WHERE tenant_id = $1 AND id = $2`, tid, f.id, f.short)
	// ... and a later one put the class back, but not the date.
	exec(t, db, `UPDATE findings SET priority_class = 'P2' WHERE tenant_id = $1 AND id = $2`, tid, f.id)
	return f
}

func deadline(t *testing.T, db *sql.DB, id string) (time.Time, string) {
	t.Helper()
	var d time.Time
	var status sql.NullString
	if err := db.QueryRowContext(context.Background(), `SELECT sla_deadline, sla_status FROM findings WHERE id = $1`, id).Scan(&d, &status); err != nil {
		t.Fatal(err)
	}
	return d.UTC(), status.String
}

func count(t *testing.T, db *sql.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

// options asks for one organization. The history rows of a test are written
// now, after the released cut-off, so the tests move it.
func options(o org) Options {
	return Options{Bug: versionMatchCap2026, Tenant: &o.id, Before: time.Now().Add(day), BatchSize: 2}
}

func run(t *testing.T, db *sql.DB, opts Options) *Report {
	t.Helper()
	rep, err := Run(context.Background(), db, opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return rep
}

func apply(t *testing.T, db *sql.DB, o org, expect int) (*Report, string) {
	t.Helper()
	opts := options(o)
	opts.Apply, opts.Expect, opts.UndoPath = true, expect, filepath.Join(t.TempDir(), "undo.csv")
	return run(t, db, opts), opts.UndoPath
}

func TestSLACorrect_RestoresRecordedDate(t *testing.T) {
	db := openDB(t)
	o := seedOrg(t, db)
	tid := o.id.String()
	// Three findings over a page size of two.
	fs := []seeded{seedFinding(t, db, o, capped()), seedFinding(t, db, o, capped()), seedFinding(t, db, o, capped())}
	userID := shared.NewID().String()
	exec(t, db, `INSERT INTO users (id, email, name) VALUES ($1, $2, 'admin')`, userID, userID+"@example.com")
	t.Cleanup(func() { _, _ = db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, userID) })
	exec(t, db, `INSERT INTO tenant_members (tenant_id, user_id, role) VALUES ($1, $2, 'owner')`, tid, userID)

	rep, _ := apply(t, db, o, 3)
	if rep.Applied != 3 {
		t.Fatalf("applied = %d, want 3", rep.Applied)
	}
	for _, f := range fs {
		if got, _ := deadline(t, db, f.id); !got.Equal(f.long) {
			t.Errorf("deadline = %s, want the recorded %s", got, f.long)
		}
		if n := count(t, db, `SELECT count(*) FROM finding_activities WHERE tenant_id = $1 AND finding_id = $2
			AND activity_type = 'sla_rebaselined' AND changes->>'reason' = 'platform_correction' AND changes->>'bug' = $3`,
			tid, f.id, versionMatchCap2026); n != 1 {
			t.Errorf("history entries = %d, want 1", n)
		}
	}
	if n := count(t, db, `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'finding.sla_corrected'`, tid); n != 1 {
		t.Errorf("audit entries = %d, want 1", n)
	}
	if n := count(t, db, `SELECT count(*) FROM notifications WHERE tenant_id = $1 AND audience_id = $2`, tid, userID); n != 1 {
		t.Errorf("notices = %d, want 1", n)
	}

	// A second run finds nothing to do.
	if again := run(t, db, options(o)); again.Total != 0 {
		t.Errorf("second run total = %d, want 0", again.Total)
	}
}

func TestSLACorrect_StillOverdue(t *testing.T) {
	db := openDB(t)
	o := seedOrg(t, db)
	f := seedFinding(t, db, o, overdue())
	exec(t, db, `UPDATE findings SET sla_status = 'overdue', sla_breach_notified_at = NOW() WHERE id = $1`, f.id)

	rep, _ := apply(t, db, o, 1)
	if tr := rep.Tenants[0]; tr.OverdueBefore != 1 || tr.OverdueAfter != 1 {
		t.Errorf("overdue %d -> %d, want 1 -> 1", tr.OverdueBefore, tr.OverdueAfter)
	}
	got, status := deadline(t, db, f.id)
	if !got.Equal(f.long) || status != "overdue" {
		t.Errorf("deadline, status = %s %s, want %s overdue", got, status, f.long)
	}
	if n := count(t, db, `SELECT count(*) FROM findings WHERE id = $1 AND sla_breach_notified_at IS NOT NULL`, f.id); n != 1 {
		t.Error("the sent-notice mark was cleared: the breach would be announced again")
	}
}

func TestSLACorrect_RealRaiseUntouched(t *testing.T) {
	db := openDB(t)
	o := seedOrg(t, db)
	set := func(column string) func(seeded) {
		return func(f seeded) { exec(t, db, `UPDATE findings SET `+column+` WHERE id = $1`, f.id) }
	}
	cases := map[string]func(seeded){
		skipClassChanged: set(`priority_class = 'P1'`),
		skipKEV:          set(`is_in_kev = true`),
		skipConfirmed:    set(`metadata = '{"version_match":{"confirmed_by":"someone"}}'`),
		skipPinned:       set(`priority_class_override = true`),
		skipTool:         set(`tool_name = 'nuclei'`),
		// Shortened a second time and put back: the date alone no longer tells.
		skipTightenings: func(f seeded) {
			set(`sla_deadline = sla_deadline - interval '1 day'`)(f)
			restart(t, db, `UPDATE findings SET sla_deadline = sla_deadline + interval '1 day' WHERE id = $1`, f.id)
		},
		skipDeadlineChanged: func(f seeded) {
			restart(t, db, `UPDATE findings SET sla_deadline = sla_deadline + interval '2 days' WHERE id = $1`, f.id)
		},
	}
	before := map[string]time.Time{}
	for _, change := range cases {
		f := seedFinding(t, db, o, capped())
		change(f)
		before[f.id], _ = deadline(t, db, f.id)
	}
	confident := seedFinding(t, db, o, opt{confidence: 95, longIn: 60 * day, shortIn: 7 * day})
	before[confident.id] = confident.short

	rep, _ := apply(t, db, o, 0)
	if rep.Applied != 0 {
		t.Fatalf("applied = %d, want 0", rep.Applied)
	}
	for id, want := range before {
		if got, _ := deadline(t, db, id); !got.Equal(want) {
			t.Errorf("deadline moved to %s, want %s", got, want)
		}
	}
	skipped := rep.Tenants[0].Skipped
	for reason := range cases {
		if skipped[reason] != 1 {
			t.Errorf("skipped[%s] = %d, want 1 (all: %v)", reason, skipped[reason], skipped)
		}
	}
	if skipped[skipConfidence] != 1 {
		t.Errorf("skipped[%s] = %d, want 1", skipConfidence, skipped[skipConfidence])
	}
}

// History written after the fault was fixed is not the fault's.
func TestSLACorrect_AfterCutoffUntouched(t *testing.T) {
	db := openDB(t)
	o := seedOrg(t, db)
	seedFinding(t, db, o, capped())
	opts := options(o)
	opts.Before = time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC)
	if rep := run(t, db, opts); rep.Total != 0 || len(rep.Tenants) != 0 {
		t.Errorf("total = %d, want 0: the history is newer than the cut-off", rep.Total)
	}
}

func TestSLACorrect_ClosedInTime(t *testing.T) {
	db := openDB(t)
	o := seedOrg(t, db)
	f := seedFinding(t, db, o, overdue())
	exec(t, db, `UPDATE findings SET status = 'resolved', resolved_at = $2 WHERE id = $1`, f.id, time.Now().Add(-2*day))
	if _, status := deadline(t, db, f.id); status != "exceeded" {
		t.Fatalf("setup: status = %s, want exceeded", status)
	}
	rep, _ := apply(t, db, o, 1)
	if tr := rep.Tenants[0]; tr.Closed != 1 || tr.LateBefore != 1 || tr.LateAfter != 0 {
		t.Errorf("closed, late = %d %d -> %d, want 1 1 -> 0", tr.Closed, tr.LateBefore, tr.LateAfter)
	}
	if _, status := deadline(t, db, f.id); status != "on_track" {
		t.Errorf("status = %s, want on_track", status)
	}
}

func TestSLACorrect_DryRunExpectUndo(t *testing.T) {
	db := openDB(t)
	o := seedOrg(t, db)
	f := seedFinding(t, db, o, capped())
	unchanged := func(step string) {
		t.Helper()
		if got, _ := deadline(t, db, f.id); !got.Equal(f.short) {
			t.Fatalf("%s: deadline = %s, want %s", step, got, f.short)
		}
	}

	rep := run(t, db, options(o))
	if rep.Total != 1 || rep.Applied != 0 {
		t.Fatalf("dry run total, applied = %d %d, want 1 0", rep.Total, rep.Applied)
	}
	if tr := rep.Tenants[0]; tr.MinDays != 53 || tr.MaxDays != 53 {
		t.Errorf("days = %d..%d, want 53..53", tr.MinDays, tr.MaxDays)
	}
	unchanged("dry run")

	undo := filepath.Join(t.TempDir(), "undo.csv")
	opts := options(o)
	opts.Apply, opts.Expect = true, 1
	if _, err := Run(context.Background(), db, opts); !errors.Is(err, errNeedsUndo) {
		t.Errorf("without -undo: %v", err)
	}
	opts.UndoPath, opts.Expect = undo, -1
	if _, err := Run(context.Background(), db, opts); !errors.Is(err, errNeedsExpect) {
		t.Errorf("without -expect: %v", err)
	}
	opts.Expect = 2
	if _, err := Run(context.Background(), db, opts); !errors.Is(err, errExpect) {
		t.Errorf("wrong -expect: %v", err)
	}
	unchanged("refusals")
	if _, err := os.Stat(undo); err == nil {
		t.Error("a refused run wrote an undo file")
	}

	opts.Expect = 1
	run(t, db, opts)
	info, err := os.Stat(undo)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("undo file: %v %v", info, err)
	}
	// An existing undo file is never overwritten.
	opts.Expect = 0
	if _, err := Run(context.Background(), db, opts); err == nil {
		t.Error("overwrote the undo file")
	}

	back := options(o)
	back.RevertPath = undo
	if rep := run(t, db, back); rep.Total != 1 || rep.Applied != 0 {
		t.Fatalf("revert preview total, applied = %d %d, want 1 0", rep.Total, rep.Applied)
	}
	const history = `SELECT count(*) FROM finding_activities WHERE finding_id = $1`
	rows := count(t, db, history, f.id)
	back.Apply = true
	if rep := run(t, db, back); rep.Applied != 1 {
		t.Fatalf("reverted = %d, want 1", rep.Applied)
	}
	unchanged("revert")
	if n := count(t, db, history, f.id); n <= rows {
		t.Errorf("history rows %d -> %d: a revert only adds", rows, n)
	}
	// After a revert the finding can be corrected again.
	if rep := run(t, db, options(o)); rep.Total != 1 {
		t.Errorf("after revert total = %d, want 1 (%v)", rep.Total, rep.Tenants)
	}
}

// "Why this date" is told about a correction until it is taken back.
func TestSLACorrect_ClockShowsCorrection(t *testing.T) {
	db := openDB(t)
	o := seedOrg(t, db)
	f := seedFinding(t, db, o, capped())
	id := shared.MustIDFromString(f.id)
	repo := postgres.NewFindingSLARestartRepository(&postgres.DB{DB: db})
	clock := func() *time.Time {
		t.Helper()
		c, err := repo.SLAClock(context.Background(), o.id, id)
		if err != nil {
			t.Fatal(err)
		}
		if c.Correction == nil {
			return nil
		}
		return &c.Correction.To
	}
	if clock() != nil {
		t.Fatal("a correction before any run")
	}
	_, undo := apply(t, db, o, 1)
	if to := clock(); to == nil || !to.Equal(f.long) {
		t.Fatalf("correction to = %v, want %s", to, f.long)
	}
	back := options(o)
	back.Apply, back.RevertPath = true, undo
	run(t, db, back)
	if clock() != nil {
		t.Error("a reverted correction still shows")
	}
}

// A revert leaves a deadline that was changed since the run.
func TestSLACorrect_RevertKeepsLaterChange(t *testing.T) {
	db := openDB(t)
	o := seedOrg(t, db)
	f := seedFinding(t, db, o, capped())
	_, undo := apply(t, db, o, 1)
	exec(t, db, `UPDATE findings SET sla_deadline = sla_deadline - interval '3 days' WHERE id = $1`, f.id)

	back := options(o)
	back.Apply, back.RevertPath = true, undo
	if rep := run(t, db, back); rep.Applied != 0 {
		t.Errorf("reverted = %d, want 0", rep.Applied)
	}
	if got, _ := deadline(t, db, f.id); !got.Equal(f.long.Add(-3 * day)) {
		t.Errorf("deadline = %s", got)
	}
}

func TestSLACorrect_OtherTenant(t *testing.T) {
	db := openDB(t)
	o, other := seedOrg(t, db), seedOrg(t, db)
	seedFinding(t, db, o, capped())
	theirs := seedFinding(t, db, other, capped())
	apply(t, db, o, 1)
	if got, _ := deadline(t, db, theirs.id); !got.Equal(theirs.short) {
		t.Errorf("another organization's deadline moved to %s", got)
	}
}

func TestSLACorrect_UnknownBugRefused(t *testing.T) {
	opts := Options{Bug: "anything", Apply: true, UndoPath: "x", Expect: 1}
	if _, err := Run(context.Background(), nil, opts); !errors.Is(err, errUnknownBug) {
		t.Errorf("err = %v, want unknown bug", err)
	}
}
