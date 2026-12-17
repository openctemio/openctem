package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Migration vuln_matching_never_chosen turns vulnerability matching on for
// organizations whose stored enabled=false nobody chose (no
// tenant.vuln_matching_updated audit row), keeping the rest of the section.
// A saved choice is kept, another organization's audit row changes nothing,
// an absent section is left to the code's default; it runs twice to the same
// result, writes no audit row, and its down changes nothing.
func TestVulnMatchingNeverChosenMigration_DB(t *testing.T) {
	ctx := context.Background()
	dir := "../../../migrations"
	v := testdb.MigrationVersion(t, dir, "vuln_matching_never_chosen")
	db := testdb.EmptyDatabase(t, "vuln_match_on")
	testdb.Migrate(t, db, dir, 0, v-1, false)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	tenant := func(settings string) shared.ID {
		t.Helper()
		id := shared.NewID()
		exec(`INSERT INTO tenants (id, name, slug, settings) VALUES ($1, $2, $2, $3::jsonb)`, id.String(), "t-"+id.String(), settings)
		return id
	}
	audited := func(tenantID shared.ID) {
		t.Helper()
		exec(`INSERT INTO audit_logs (tenant_id, action, resource_type, resource_id, changes)
			VALUES ($1, 'tenant.vuln_matching_updated', 'tenant', $2, '{}'::jsonb)`, tenantID.String(), tenantID.String())
	}

	written := tenant(`{"vuln_matching":{"enabled":false,"min_severity":"medium","internet_facing_only":true}}`)
	chosenOff := tenant(`{"vuln_matching":{"enabled":false}}`)
	audited(chosenOff)
	on := tenant(`{"vuln_matching":{"enabled":true}}`)
	absent := tenant(`{"closure":{"mode":"review"}}`)
	stranger := tenant(`{"vuln_matching":{"enabled":false}}`)
	audited(tenant(`{}`)) // another organization's choice

	read := func(id shared.ID) (enabled, severity, internet, present string) {
		t.Helper()
		var e, s, i *string
		var p bool
		if err := db.QueryRowContext(ctx, `SELECT settings->'vuln_matching'->>'enabled', settings->'vuln_matching'->>'min_severity',
			settings->'vuln_matching'->>'internet_facing_only', settings ? 'vuln_matching' FROM tenants WHERE id = $1`, id.String()).Scan(&e, &s, &i, &p); err != nil {
			t.Fatal(err)
		}
		deref := func(v *string) string {
			if v == nil {
				return ""
			}
			return *v
		}
		if p {
			present = "yes"
		}
		return deref(e), deref(s), deref(i), present
	}
	var auditBefore int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_logs`).Scan(&auditBefore); err != nil {
		t.Fatal(err)
	}
	check := func(stage string) {
		t.Helper()
		if e, s, i, _ := read(written); e != "true" || s != "medium" || i != "true" {
			t.Errorf("%s: never chosen = enabled %q severity %q internet %q, want true, medium and true kept", stage, e, s, i)
		}
		if e, _, _, _ := read(stranger); e != "true" {
			t.Errorf("%s: never chosen (another org audited) = %q, want true", stage, e)
		}
		if e, _, _, _ := read(chosenOff); e != "false" {
			t.Errorf("%s: saved off = %q, want kept false", stage, e)
		}
		if e, _, _, _ := read(on); e != "true" {
			t.Errorf("%s: on = %q, want true", stage, e)
		}
		if _, _, _, p := read(absent); p != "" {
			t.Errorf("%s: absent section was written (the code reads the default)", stage)
		}
		var auditAfter int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_logs`).Scan(&auditAfter); err != nil {
			t.Fatal(err)
		}
		if auditAfter != auditBefore {
			t.Errorf("%s: audit rows %d -> %d, want none written", stage, auditBefore, auditAfter)
		}
	}

	testdb.Migrate(t, db, dir, v, v, false)
	check("up")
	testdb.Migrate(t, db, dir, v, v, false) // idempotent
	check("again")
	testdb.Migrate(t, db, dir, v, v, true) // down: no-op
	check("down")
}
