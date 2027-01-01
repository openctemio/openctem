package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// policyTriggerFixture is a tenant with a default SLA policy and a second one
// that governs nothing (not default, attached to no asset). Both go away with
// the tenant.
type policyTriggerFixture struct {
	t               *testing.T
	db              *sql.DB
	tenant          shared.ID
	def, unattached shared.ID
}

func newPolicyTriggerFixture(t *testing.T) *policyTriggerFixture {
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
	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		testdb.Skipf(t, "cannot reach DATABASE_URL: %v", err)
	}
	f := &policyTriggerFixture{t: t, db: db, tenant: seedTestTenant(ctx, t, db), def: shared.NewID(), unattached: shared.NewID()}
	f.exec(`INSERT INTO sla_policies (id, tenant_id, name, is_default) VALUES ($1, $2, 'default', TRUE)`, f.def.String(), f.tenant.String())
	f.exec(`INSERT INTO sla_policies (id, tenant_id, name, is_default) VALUES ($1, $2, 'spare', FALSE)`, f.unattached.String(), f.tenant.String())
	return f
}

func (f *policyTriggerFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(context.Background(), q, args...); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
}

// queued counts the recalculations the SLA policy changes asked for while fn ran.
func (f *policyTriggerFixture) queued(fn func()) int {
	f.t.Helper()
	count := func() (n int) {
		if err := f.db.QueryRowContext(context.Background(),
			`SELECT count(*) FROM scoring_changes WHERE tenant_id = $1 AND source = 'sla_policy'`, f.tenant.String()).Scan(&n); err != nil {
			f.t.Fatal(err)
		}
		return n
	}
	before := count()
	fn()
	return count() - before
}

func TestPolicyTrigger_KEVCapOnlyChange_Queues(t *testing.T) {
	f := newPolicyTriggerFixture(t)
	if n := f.queued(func() { f.exec(`UPDATE sla_policies SET kev_cap_days = 3 WHERE id = $1`, f.def.String()) }); n != 1 {
		t.Errorf("recalculations after a known exploited cap change = %d, want 1", n)
	}
}

func TestPolicyTrigger_WarningPercentOrNonDefault_DoesNotQueue(t *testing.T) {
	f := newPolicyTriggerFixture(t)
	if n := f.queued(func() {
		f.exec(`UPDATE sla_policies SET warning_threshold_percent = 55 WHERE id = $1`, f.def.String())
	}); n != 0 {
		t.Errorf("recalculations after a warning threshold change = %d, want 0 (no deadline depends on it)", n)
	}
	if n := f.queued(func() {
		f.exec(`UPDATE sla_policies SET critical_days = 3, kev_cap_days = 2 WHERE id = $1`, f.unattached.String())
	}); n != 0 {
		t.Errorf("recalculations after changing a policy that governs nothing = %d, want 0", n)
	}
	other := shared.NewID()
	if n := f.queued(func() {
		f.exec(`INSERT INTO sla_policies (id, tenant_id, name, is_default) VALUES ($1, $2, 'draft', FALSE)`, other.String(), f.tenant.String())
		f.exec(`DELETE FROM sla_policies WHERE id = $1`, other.String())
	}); n != 0 {
		t.Errorf("recalculations after adding and removing such a policy = %d, want 0", n)
	}
	// Making another policy the default changes what governs.
	if n := f.queued(func() {
		f.exec(`UPDATE sla_policies SET is_default = FALSE WHERE id = $1`, f.def.String())
		f.exec(`UPDATE sla_policies SET is_default = TRUE WHERE id = $1`, f.unattached.String())
	}); n != 2 {
		t.Errorf("recalculations after switching the default = %d, want 2", n)
	}
}

// A day without a compliance figure reads as no data, never as 0 % or 100 %.
func TestRiskTrend_NoFigureStaysEmpty(t *testing.T) {
	f := newPolicyTriggerFixture(t)
	f.exec(`INSERT INTO risk_snapshots (tenant_id, snapshot_date, sla_compliance_pct)
		VALUES ($1, (now() AT TIME ZONE 'UTC')::date, NULL)`, f.tenant.String())
	points, err := NewDashboardRepository(f.db).GetRiskTrend(context.Background(), f.tenant, 7)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(points)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"sla_compliance_pct":null`) {
		t.Errorf("trend = %s, want sla_compliance_pct null", raw)
	}
}
