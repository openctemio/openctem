package controller

import (
	"context"
	"database/sql"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// slaDB is one tenant with one asset, for the SLA job tests.
type slaDB struct {
	t             *testing.T
	db            *sql.DB
	tenant, asset shared.ID
}

func newSLADB(t *testing.T) *slaDB {
	t.Helper()
	url := testdb.URL()
	if url == "" {
		testdb.Skipf(t, "DATABASE_URL not set")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(context.Background()); err != nil {
		testdb.Skipf(t, "cannot reach DATABASE_URL: %v", err)
	}
	f := &slaDB{t: t, db: db, tenant: shared.NewID(), asset: shared.NewID()}
	f.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'sla job test', $2)`, f.tenant.String(), "slaj-"+f.tenant.String())
	t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM findings WHERE tenant_id = $1`, `DELETE FROM assets WHERE tenant_id = $1`,
			`DELETE FROM sla_policies WHERE tenant_id = $1`, `DELETE FROM tenants WHERE id = $1`,
		} {
			_, _ = db.ExecContext(context.Background(), q, f.tenant.String())
		}
	})
	f.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'host')`,
		f.asset.String(), f.tenant.String(), "slaj-"+f.asset.String())
	return f
}

func (f *slaDB) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(context.Background(), q, args...); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
}

// finding seeds an open finding on the asset, due in dueIn (nil: no deadline).
func (f *slaDB) finding(dueIn *time.Duration) shared.ID {
	f.t.Helper()
	id := shared.NewID()
	var deadline *time.Time
	if dueIn != nil {
		d := time.Now().Add(*dueIn)
		deadline = &d
	}
	f.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, first_detected_at, sla_deadline, sla_status)
		VALUES ($1, $2, $3, 'sca', 'test', 'msg', 'high', $4, 'new', NOW() - interval '10 days', $5, 'on_track')`,
		id.String(), f.tenant.String(), f.asset.String(), "fp-"+id.String(), deadline)
	return id
}

// breaches runs one escalation pass and counts the breach events of id.
func (f *slaDB) breaches(id shared.ID) int {
	f.t.Helper()
	c := NewSLAEscalationController(f.db, logger.NewNop())
	pub := &captureBreachPub{}
	c.SetBreachPublisher(pub)
	if _, err := c.Reconcile(context.Background()); err != nil {
		f.t.Fatalf("reconcile: %v", err)
	}
	n := 0
	for _, ev := range pub.events {
		if ev.FindingID == id {
			n++
		}
	}
	return n
}

// moveDeadline writes a deadline the way a decision that may move it later
// does (severity downgrade, restart).
func (f *slaDB) moveDeadline(id shared.ID, dueIn time.Duration) {
	f.t.Helper()
	tx, err := f.db.BeginTx(context.Background(), nil)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(context.Background(), `SET LOCAL openctem.sla_restart = on`); err != nil {
		f.t.Fatal(err)
	}
	if _, err := tx.ExecContext(context.Background(), `UPDATE findings SET sla_deadline = $2, sla_status = 'on_track' WHERE id = $1`,
		id.String(), time.Now().Add(dueIn)); err != nil {
		f.t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		f.t.Fatal(err)
	}
}

// A deadline moved later, to a date still ahead, starts a new announcement:
// when that date passes the breach is told again.
func TestSeverityRelax_ClearsNotified(t *testing.T) {
	f := newSLADB(t)
	due := -time.Hour
	id := f.finding(&due)
	if n := f.breaches(id); n != 1 {
		t.Fatalf("first breach events = %d, want 1", n)
	}
	// Later but already past: still the same breach.
	f.moveDeadline(id, -time.Minute)
	if n := f.breaches(id); n != 0 {
		t.Fatalf("breach events after a move that stays in the past = %d, want 0", n)
	}
	f.moveDeadline(id, 48*time.Hour)
	var marked int
	if err := f.db.QueryRowContext(context.Background(), `SELECT count(*) FROM findings WHERE id = $1
		AND (sla_breach_notified_at IS NOT NULL OR sla_at_risk_notified_at IS NOT NULL)`, id.String()).Scan(&marked); err != nil {
		t.Fatal(err)
	}
	if marked != 0 {
		t.Error("the notified marks of the old deadline were kept")
	}
	f.moveDeadline(id, -time.Second) // the new date passes
	if n := f.breaches(id); n != 1 {
		t.Errorf("breach events for the new deadline = %d, want 1", n)
	}
}

// The policy that says whether anyone is told is the one that governs the
// finding's practice: the compliance policy never decides for a vulnerability.
func TestEscalation_IgnoresCompliancePolicyForVulnerability(t *testing.T) {
	f := newSLADB(t)
	f.exec(`INSERT INTO sla_policies (id, tenant_id, name, practice, is_default, escalation_enabled, created_at)
		VALUES ($1, $2, 'compliance', 'compliance', TRUE, FALSE, NOW() - interval '1 day')`, shared.NewID().String(), f.tenant.String())
	f.exec(`INSERT INTO sla_policies (id, tenant_id, name, is_default, escalation_enabled)
		VALUES ($1, $2, 'default', TRUE, TRUE)`, shared.NewID().String(), f.tenant.String())
	due := -time.Hour
	id := f.finding(&due)
	if n := f.breaches(id); n != 1 {
		t.Errorf("breach events = %d, want 1 (the compliance policy does not govern a vulnerability)", n)
	}
}

// A finding on an asset that is out of scope is not escalated.
func TestEscalation_SkipsOutOfScopeAsset(t *testing.T) {
	f := newSLADB(t)
	due := -time.Hour
	id := f.finding(&due)
	f.exec(`UPDATE assets SET out_of_scope_kind = 'retired', out_of_scope_since = NOW() WHERE id = $1`, f.asset.String())
	// The scope reconciler copies the asset's flag onto its findings.
	f.exec(`UPDATE findings SET asset_out_of_scope = TRUE WHERE id = $1`, id)
	if n := f.breaches(id); n != 0 {
		t.Errorf("breach events = %d, want 0 for an asset out of scope", n)
	}
}

// With no open finding that has a deadline there is no compliance figure:
// the snapshot stores no value, not 100 %.
func TestRiskSnapshot_NoDeadlines_NoData(t *testing.T) {
	f := newSLADB(t)
	f.finding(nil)
	if _, err := NewRiskSnapshotController(f.db, logger.NewNop()).Reconcile(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	var pct sql.NullFloat64
	if err := f.db.QueryRowContext(context.Background(), `SELECT sla_compliance_pct FROM risk_snapshots
		WHERE tenant_id = $1 AND snapshot_date = (now() AT TIME ZONE 'UTC')::date`, f.tenant.String()).Scan(&pct); err != nil {
		t.Fatal(err)
	}
	if pct.Valid {
		t.Errorf("sla_compliance_pct = %v, want no value", pct.Float64)
	}
}
