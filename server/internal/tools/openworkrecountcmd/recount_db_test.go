package openworkrecountcmd

import (
	"context"
	"database/sql"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const noAsset = "00000000-0000-0000-0000-000000000000"

type env struct {
	t  *testing.T
	db *sql.DB
}

func (e env) exec(q string, args ...any) {
	e.t.Helper()
	if _, err := e.db.ExecContext(context.Background(), q, args...); err != nil {
		e.t.Fatalf("exec %s: %v", q, err)
	}
}

// day is the UTC day n days ago, as text.
func day(n int) string { return time.Now().UTC().AddDate(0, 0, -n).Format(time.DateOnly) }

func (e env) tenant() shared.ID {
	e.t.Helper()
	id := shared.NewID()
	e.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'T', $2)`, id.String(), "recount-"+id.String())
	return id
}

// open is findings open now, of one severity and class, on one asset.
func (e env) open(tenant shared.ID, asset, severity, class string, n int) {
	e.exec(`INSERT INTO dash_asset_state (tenant_id, asset_id, lens, severity, priority_class, sla_state, source, kev, reachable, age_band, pentest_campaign_id, finding_count)
		VALUES ($1, $2, 'open', $3, $4, 'none', 'dast', false, false, '0-30', $5, $6)`,
		tenant.String(), asset, severity, class, noAsset, n)
}

// change is the net change of the open count on one day.
func (e env) change(tenant shared.ID, ago int, severity string, net int) {
	e.exec(`INSERT INTO dash_asset_day (tenant_id, day, asset_id, severity, priority_class, pentest_campaign_id, net_open_delta)
		VALUES ($1, $2, $3, $4, 'none', $3, $5)`, tenant.String(), day(ago), noAsset, severity, net)
}

func (e env) snapshot(tenant shared.ID, ago, open int) {
	e.exec(`INSERT INTO risk_snapshots (tenant_id, snapshot_date, findings_open) VALUES ($1, $2, $3)`, tenant.String(), day(ago), open)
}

// stored is "open/work" per snapshot day, oldest first; "-" is not known.
func (e env) stored(tenant shared.ID) string {
	e.t.Helper()
	var s string
	if err := e.db.QueryRowContext(context.Background(), `SELECT COALESCE(string_agg(findings_open::text || '/' || COALESCE(findings_open_work::text, '-'), ' ' ORDER BY snapshot_date), '')
		FROM risk_snapshots WHERE tenant_id = $1`, tenant.String()).Scan(&s); err != nil {
		e.t.Fatal(err)
	}
	return s
}

// The recount fills only the work of old days from finding history: a dry run
// writes nothing, the stored open counts never change, a day whose recounted
// work is larger than its total stays blank, a second run changes nothing,
// undo empties what the run wrote, and another organization is untouched.
func TestOpenWorkRecount_DryRunUndo(t *testing.T) {
	e := env{t: t, db: testdb.PrivateDatabase(t, "openworkrecount", "../../../migrations")}
	ctx := context.Background()
	tn, other := e.tenant(), e.tenant()

	// Now: 3 high and 7 informational open, and 5 more on a private program
	// asset that no figure counts.
	private := shared.NewID().String()
	e.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, program_only) VALUES ($1, $2, 'p.example.com', 'domain', true)`, private, tn.String())
	e.open(tn, noAsset, "high", "P1", 3)
	e.open(tn, noAsset, "info", "none", 7)
	e.open(tn, private, "high", "P1", 5)
	// 2 days ago: 1 high and 2 informational found. Yesterday: 4 informational found.
	e.change(tn, 2, "high", 1)
	e.change(tn, 2, "info", 2)
	e.change(tn, 1, "info", 4)
	// So: end of 3 days ago = 3 (work 2), 2 days ago = 6 (work 3), yesterday = 10 (work 3).
	e.snapshot(tn, 4, 1)  // the work (2) is larger than the stored total
	e.snapshot(tn, 3, 3)  // matches
	e.snapshot(tn, 2, 5)  // taken before a finding arrived
	e.snapshot(tn, 1, 10) // matches
	e.snapshot(tn, 0, 10) // today: the daily job's day, never recounted
	e.open(other, noAsset, "high", "P1", 9)
	e.snapshot(other, 1, 9)

	const blank = "1/- 3/- 5/- 10/- 10/-"
	run := time.Date(2026, 3, 5, 10, 0, 0, 123456000, time.UTC)

	dry, err := Recount(ctx, e.db, tn, false, run)
	if err != nil {
		t.Fatal(err)
	}
	want := Report{TenantID: tn.String(), Days: 4, Filled: 3, Mismatched: 2, Blank: 1, OlderRule: 4}
	if dry != want {
		t.Errorf("dry run = %+v, want %+v", dry, want)
	}
	if got := e.stored(tn); got != blank {
		t.Fatalf("a dry run wrote: %s", got)
	}

	applied, err := Recount(ctx, e.db, tn, true, run)
	if err != nil {
		t.Fatal(err)
	}
	if applied != want {
		t.Errorf("apply = %+v, want %+v", applied, want)
	}
	const filled = "1/- 3/2 5/3 10/3 10/-"
	if got := e.stored(tn); got != filled {
		t.Fatalf("stored = %s, want %s", got, filled)
	}
	if got := e.stored(other); got != "9/-" {
		t.Errorf("another organization was changed: %s", got)
	}

	again, err := Recount(ctx, e.db, tn, true, run.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if again.Filled != 0 || e.stored(tn) != filled {
		t.Errorf("second run = %+v, stored %s", again, e.stored(tn))
	}

	if n, err := Undo(ctx, e.db, tn, run.Add(time.Hour), true); err != nil || n != 0 {
		t.Errorf("undo of a run that wrote nothing = %d, %v", n, err)
	}
	if n, err := Undo(ctx, e.db, tn, run, false); err != nil || n != 3 || e.stored(tn) != filled {
		t.Errorf("undo preview = %d, %v, stored %s", n, err, e.stored(tn))
	}
	if n, err := Undo(ctx, e.db, tn, run, true); err != nil || n != 3 {
		t.Errorf("undo = %d, %v", n, err)
	}
	if got := e.stored(tn); got != blank {
		t.Errorf("after undo = %s, want %s", got, blank)
	}
}
