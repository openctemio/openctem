package postgres

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func controlLoweringDB(t *testing.T) *sql.DB {
	t.Helper()
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// seedControlled creates an organization with one control on one asset and one
// open finding on it.
func seedControlled(t *testing.T, db *sql.DB, factor float64, result, findingType string) shared.ID {
	t.Helper()
	id := shared.NewID()
	mustExec(t, db, `INSERT INTO tenants (id, name, slug) VALUES ($1,'control-lowering',$2)`, id.String(), "cl-"+id.String())
	t.Cleanup(func() { _, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id=$1`, id.String()) })
	var asset, control string
	if err := db.QueryRowContext(context.Background(), `INSERT INTO assets (tenant_id, name, asset_type) VALUES ($1,$2,'domain') RETURNING id`,
		id.String(), id.String()+".example.com").Scan(&asset); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(context.Background(), `INSERT INTO compensating_controls
		(tenant_id, name, control_type, status, reduction_factor, test_result, last_tested_at, expires_at)
		VALUES ($1, 'waf', 'runtime', 'active', $2, $3, now(), now() + interval '30 days') RETURNING id`,
		id.String(), factor, result).Scan(&control); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, `INSERT INTO compensating_control_assets (control_id, asset_id) VALUES ($1,$2)`, control, asset)
	mustExec(t, db, `INSERT INTO findings (tenant_id, asset_id, source, tool_name, severity, message, fingerprint, finding_type)
		VALUES ($1,$2,'sast','t','critical','m', gen_random_uuid()::text, $3)`, id.String(), asset, findingType)
	return id
}

func setEnds(t *testing.T, db *sql.DB, id shared.ID, ends time.Time) {
	t.Helper()
	mustExec(t, db, `UPDATE tenants SET control_lowering_ends_at = $2 WHERE id = $1`, id.String(), ends)
}

func controlRuleChanges(t *testing.T, db *sql.DB, id shared.ID) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM scoring_changes WHERE tenant_id=$1 AND source='control_rule'`,
		id.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The upgrade gives a notice period to exactly the organizations whose
// controls could lower a priority.
func TestControlLowering_MigrationMatchesLookup_DB(t *testing.T) {
	db := controlLoweringDB(t)
	with := seedControlled(t, db, 0.25, "pass", "vulnerability")
	weak := seedControlled(t, db, 0.2, "pass", "vulnerability")
	untested := seedControlled(t, db, 0.5, "partial", "vulnerability")

	raw, err := os.ReadFile("../../../migrations/20270101180251_control_lowering_ends.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	start := strings.Index(text, "UPDATE tenants t SET")
	if start < 0 {
		t.Fatal("the migration's statement was not found")
	}
	end := strings.Index(text[start:], "\n);")
	if end < 0 {
		t.Fatal("the end of the migration's statement was not found")
	}
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(context.Background(), text[start:start+end+3]); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[shared.ID]bool{with: true, weak: false, untested: false} {
		var got bool
		if err := tx.QueryRowContext(context.Background(), `SELECT control_lowering_ends_at IS NOT NULL FROM tenants WHERE id=$1`, id.String()).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("notice period = %v, want %v", got, want)
		}
	}
}

// Two servers, or two clicks, queue the findings once; the controls and their
// links stay.
func TestControlLowering_ApplyTwice_DB(t *testing.T) {
	db := controlLoweringDB(t)
	repo := NewControlLoweringRepository(db)
	ctx := context.Background()
	id := seedControlled(t, db, 0.5, "pass", "vulnerability")
	other := seedControlled(t, db, 0.5, "pass", "vulnerability")
	now := time.Now().UTC()
	setEnds(t, db, id, now.Add(30*24*time.Hour))
	setEnds(t, db, other, now.Add(30*24*time.Hour))

	if applied, err := repo.Apply(ctx, id, now, false); err != nil || applied {
		t.Fatalf("applied before the date: %v %v", applied, err)
	}
	var wg sync.WaitGroup
	results := make(chan bool, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			applied, err := repo.Apply(ctx, id, now, true)
			if err != nil {
				t.Error(err)
			}
			results <- applied
		}()
	}
	wg.Wait()
	close(results)
	count := 0
	for applied := range results {
		if applied {
			count++
		}
	}
	if count != 1 || controlRuleChanges(t, db, id) != 1 {
		t.Fatalf("applied %d times, %d changes", count, controlRuleChanges(t, db, id))
	}
	s, err := repo.State(ctx, id)
	if err != nil || s.AppliedAt == nil || s.Pending(now) {
		t.Fatalf("state %+v %v", s, err)
	}
	var queued, links int
	if err := db.QueryRowContext(context.Background(), `SELECT (SELECT COUNT(*) FROM finding_priority_queue WHERE tenant_id=$1),
		(SELECT COUNT(*) FROM compensating_control_assets cca JOIN compensating_controls cc ON cc.id=cca.control_id WHERE cc.tenant_id=$1)`,
		id.String()).Scan(&queued, &links); err != nil {
		t.Fatal(err)
	}
	if queued != 1 || links != 1 {
		t.Fatalf("queued %d, links %d", queued, links)
	}
	// The other organization is untouched.
	if s, err := repo.State(ctx, other); err != nil || s.AppliedAt != nil || controlRuleChanges(t, db, other) != 0 {
		t.Fatalf("other organization changed: %+v %v", s, err)
	}
}

// The first notice and the reminder are each claimed once; the notice queues
// the findings only where a leaked secret was ranked by the old rule.
func TestControlLowering_Claims_DB(t *testing.T) {
	db := controlLoweringDB(t)
	repo := NewControlLoweringRepository(db)
	ctx := context.Background()
	now := time.Now().UTC()
	plain := seedControlled(t, db, 0.5, "pass", "vulnerability")
	secret := seedControlled(t, db, 0.5, "pass", "secret")
	none := seedControlled(t, db, 0.5, "pass", "vulnerability")
	setEnds(t, db, plain, now.Add(30*24*time.Hour))
	setEnds(t, db, secret, now.Add(30*24*time.Hour))

	for id, changes := range map[shared.ID]int{plain: 0, secret: 1} {
		for i, want := range []bool{true, false} {
			if got, err := repo.ClaimNotice(ctx, id, now); err != nil || got != want {
				t.Fatalf("claim %d: %v %v", i, got, err)
			}
		}
		if got := controlRuleChanges(t, db, id); got != changes {
			t.Fatalf("changes at the notice = %d, want %d", got, changes)
		}
	}
	if got, err := repo.ClaimNotice(ctx, none, now); err != nil || got {
		t.Fatalf("an organization without a notice period was claimed: %v %v", got, err)
	}
	lead := 7 * 24 * time.Hour
	if got, _ := repo.ClaimReminder(ctx, plain, now.Add(time.Hour), lead); got {
		t.Fatal("reminder 30 days before the end")
	}
	late := now.Add(24 * 24 * time.Hour)
	for i, want := range []bool{true, false} {
		if got, err := repo.ClaimReminder(ctx, plain, late, lead); err != nil || got != want {
			t.Fatalf("reminder %d: %v %v", i, got, err)
		}
	}
}

// Due means the date has passed and nothing is queued yet.
func TestControlLowering_Due_DB(t *testing.T) {
	db := controlLoweringDB(t)
	repo := NewControlLoweringRepository(db)
	ctx := context.Background()
	id := seedControlled(t, db, 0.5, "pass", "vulnerability")
	check := func(step string, want bool) {
		t.Helper()
		due, err := repo.ControlLoweringDue(ctx, id)
		if err != nil || due != want {
			t.Fatalf("%s: due = %v (%v), want %v", step, due, err, want)
		}
	}
	setEnds(t, db, id, time.Now().Add(time.Hour))
	check("in the notice period", false)
	setEnds(t, db, id, time.Now().Add(-time.Minute))
	check("end date passed", true)
	if applied, err := repo.Apply(ctx, id, time.Now().UTC(), false); err != nil || !applied {
		t.Fatalf("apply: %v %v", applied, err)
	}
	check("applied", false)
}
