package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Migration retest_auto_resolve_never_chosen removes the creation default
// auto_resolve=false of organizations that never saved their retest
// settings, so they read the new default (a confirmed retest follows the
// closing mode). A saved choice (any tenant.retest_updated audit row of the
// organization, or a stored true) is kept; another organization's audit row
// changes nothing; it runs twice to the same result and its down changes
// nothing.
func TestRetestAutoResolveNeverChosenMigration_DB(t *testing.T) {
	ctx := context.Background()
	dir := "../../../migrations"
	v := testdb.MigrationVersion(t, dir, "retest_auto_resolve_never_chosen")
	db := testdb.EmptyDatabase(t, "retest_autoresolve")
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
			VALUES ($1, 'tenant.retest_updated', 'tenant', $2, '{}'::jsonb)`, tenantID.String(), tenantID.String())
	}
	const created = `{"retest":{"auto_enabled":false,"auto_resolve":false},"closure":{"mode":"auto"}}`

	untouched := tenant(created)                                                    // creation default, never saved
	chosenOff := tenant(created)                                                    // saved off by a person
	chosenOn := tenant(`{"retest":{"auto_enabled":true,"auto_resolve":true}}`)      // saved on
	storedTrue := tenant(`{"retest":{"auto_resolve":true}}`)                        // on without an audit row
	noSection := tenant(`{"closure":{"mode":"review"}}`)                            // never had the section
	withInterval := tenant(`{"retest":{"interval_hours":48,"auto_resolve":false}}`) // other keys stay
	otherAudited := tenant(created)                                                 // audited in another tenant only
	audited(chosenOff)
	audited(chosenOn)
	stranger := tenant(`{}`)
	audited(stranger)

	read := func(id shared.ID) (present bool, value string, interval string) {
		t.Helper()
		var v, iv *string
		if err := db.QueryRowContext(ctx, `SELECT settings->'retest'->>'auto_resolve', settings->'retest'->>'interval_hours'
			FROM tenants WHERE id = $1`, id.String()).Scan(&v, &iv); err != nil {
			t.Fatal(err)
		}
		if v != nil {
			present, value = true, *v
		}
		if iv != nil {
			interval = *iv
		}
		return present, value, interval
	}
	var auditBefore int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_logs`).Scan(&auditBefore); err != nil {
		t.Fatal(err)
	}
	check := func(stage string) {
		t.Helper()
		for _, id := range []shared.ID{untouched, otherAudited} {
			if present, _, _ := read(id); present {
				t.Errorf("%s: never-saved organization still stores auto_resolve", stage)
			}
		}
		if present, val, iv := read(withInterval); present || iv != "48" {
			t.Errorf("%s: never-saved with interval: auto_resolve present=%v (%s), interval %q, want removed and 48 kept", stage, present, val, iv)
		}
		if present, val, _ := read(chosenOff); !present || val != "false" {
			t.Errorf("%s: saved off = %v/%s, want kept false", stage, present, val)
		}
		for _, id := range []shared.ID{chosenOn, storedTrue} {
			if present, val, _ := read(id); !present || val != "true" {
				t.Errorf("%s: stored on = %v/%s, want kept true", stage, present, val)
			}
		}
		if present, _, _ := read(noSection); present {
			t.Errorf("%s: organization without the section gained auto_resolve", stage)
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
