package controller

import (
	"context"
	"database/sql"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// informationalFixture is one organization with work, informational, held and
// left-out findings, a member who sees one asset, and a second organization
// that no figure of the first may include.
type informationalFixture struct {
	db                    *sql.DB
	tenant, other, member shared.ID
	exec                  func(q string, args ...any)
}

// newInformationalFixture stores, for the tenant: 3 work (one overdue, one
// not seen lately), 3 informational (one overdue), 2 held (one of them
// informational), 1 out of scope, 1 compliance, 1 false positive, 1 accepted.
// The member sees the first asset: 2 work, 1 informational, 2 held.
func newInformationalFixture(t *testing.T) *informationalFixture {
	t.Helper()
	db := testdb.InZone(t, "UTC")
	ctx := context.Background()
	f := &informationalFixture{db: db, tenant: shared.NewID(), other: shared.NewID(), member: shared.NewID()}
	f.exec = func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for _, id := range []shared.ID{f.tenant, f.other} {
		f.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'informational', $2)`, id.String(), "in-"+id.String())
	}
	f.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'member')`, f.member.String(), f.member.String()+"@example.com")
	t.Cleanup(func() {
		for _, id := range []shared.ID{f.tenant, f.other} {
			_, _ = db.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, id.String())
		}
		_, _ = db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, f.member.String())
	})
	asset := func(of shared.ID, jewel bool) string {
		id := shared.NewID().String()
		f.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, criticality, is_crown_jewel)
		      VALUES ($1, $2, $3, 'host', 'high', $4)`, id, of.String(), "in-"+id, jewel)
		return id
	}
	a, b, c := asset(f.tenant, true), asset(f.tenant, false), asset(f.tenant, true)
	foreign := asset(f.other, true)

	type row struct {
		asset, severity, class, status, extra string
	}
	add := func(of shared.ID, r row) {
		t.Helper()
		id := shared.NewID().String()
		var class any
		if r.class != "" {
			class = r.class
		}
		f.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status,
				priority_class, sla_status, first_detected_at, created_at, resolved_at)
			VALUES ($1, $2, $3, 'dast', 'test', 'msg', $4, $5, $6, $7, 'on_track', now() - interval '5 days', now() - interval '5 days',
				CASE WHEN $8 THEN now() - interval '1 day' END)`,
			id, of.String(), r.asset, r.severity, id, r.status, class, r.status == "false_positive" || r.status == "accepted")
		if r.extra != "" {
			f.exec(`UPDATE findings SET `+r.extra+` WHERE id = $1`, id)
		}
	}
	for _, r := range []row{
		{a, "high", "P1", "confirmed", "sla_status = 'overdue'"},
		{a, "low", "", "confirmed", "observation_state = 'stale'"},
		{b, "info", "P3", "new", "sla_status = 'overdue'"},
		{b, "none", "P0", "new", ""},
		{a, "info", "", "new", ""},
		{c, "info", "", "new", ""},
		{a, "critical", "P0", "new", "verification_state = 'held'"},
		{a, "info", "", "new", "verification_state = 'held'"},
		{b, "high", "P1", "confirmed", "practice = 'compliance'"},
		{b, "high", "P1", "confirmed", "asset_out_of_scope = true"},
		{b, "high", "P1", "false_positive", ""},
		{b, "high", "P1", "accepted", ""},
	} {
		add(f.tenant, r)
	}
	add(f.other, row{foreign, "info", "", "new", ""})
	add(f.other, row{foreign, "high", "P1", "confirmed", ""})
	f.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		f.member.String(), f.tenant.String(), a)
	for _, id := range []shared.ID{f.tenant, f.other} {
		f.exec(`SELECT * FROM dash_process_dirty($1, 100)`, id.String())
		f.exec(`INSERT INTO dash_fact_status (tenant_id, rebuilt_at) VALUES ($1, now())
		      ON CONFLICT (tenant_id) DO UPDATE SET rebuilt_at = now()`, id.String())
	}
	return f
}

// An informational finding is not work: it is not overdue work, and it does
// not put a crown jewel at risk.
func TestExecutiveSummary_InformationalIsNotWork(t *testing.T) {
	f := newInformationalFixture(t)
	s, err := postgres.NewDashboardRepository(f.db).GetExecutiveSummary(context.Background(), f.tenant, nil, nil, 30)
	if err != nil {
		t.Fatal(err)
	}
	if s.SLABreached != 1 {
		t.Errorf("overdue = %d, want 1: the informational one is not overdue work", s.SLABreached)
	}
	if s.CrownJewelsAtRisk != 1 || s.CrownJewelsDesignated != 2 {
		t.Errorf("crown jewels at risk %d of %d, want 1 of 2: one has only informational findings", s.CrownJewelsAtRisk, s.CrownJewelsDesignated)
	}
	// All were found in the period: the change is the open work.
	if s.OpenChange == nil || *s.OpenChange != 3 {
		t.Errorf("open change = %s, want +3", change(s.OpenChange))
	}
	for _, r := range s.TopRisks {
		if r.Severity == "info" {
			t.Errorf("an informational finding is a top risk: %+v", r)
		}
	}
}
