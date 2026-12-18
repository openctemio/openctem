package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Migration custom_templates_never_chosen turns custom templates on for
// organizations that never turned them off (research note 549 OD-9): an audit
// row sensor.opt_in_changed for allow_sensor_custom_templates with to=false
// is a choice and keeps them off; another setting's row, another
// organization's row or a row turning them on is not. Empty settings (the
// code default applies) and the other security keys are left as they are; it
// writes no audit row, runs twice to the same result and its down changes
// nothing.
func TestCustomTemplatesNeverChosenMigration_DB(t *testing.T) {
	ctx := context.Background()
	dir := "../../../migrations"
	v := testdb.MigrationVersion(t, dir, "custom_templates_never_chosen")
	db := testdb.EmptyDatabase(t, "custom_tpl_on")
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
	optIn := func(tenantID shared.ID, setting string, to bool) {
		t.Helper()
		exec(`INSERT INTO audit_logs (tenant_id, action, resource_type, resource_id, metadata)
			VALUES ($1, 'sensor.opt_in_changed', 'tenant', $2, jsonb_build_object('setting', $3::text, 'from', NOT $4::boolean, 'to', $4::boolean))`,
			tenantID.String(), tenantID.String(), setting, to)
	}

	never := tenant(`{"security":{"mfa_required":true}}`)
	noSection := tenant(`{"general":{"timezone":"UTC"}}`)
	turnedOff := tenant(`{"security":{"mfa_required":true}}`)
	optIn(turnedOff, "allow_sensor_custom_templates", true)
	optIn(turnedOff, "allow_sensor_custom_templates", false)
	otherSetting := tenant(`{"security":{}}`)
	optIn(otherSetting, "allow_sensor_interactsh", false)
	alreadyOn := tenant(`{"security":{"allow_sensor_custom_templates":true}}`)
	empty := tenant(`{}`)

	read := func(id shared.ID) (value, mfa string, raw string) {
		t.Helper()
		var v, m *string
		if err := db.QueryRowContext(ctx, `SELECT settings->'security'->>'allow_sensor_custom_templates',
			settings->'security'->>'mfa_required', settings::text FROM tenants WHERE id = $1`, id.String()).Scan(&v, &m, &raw); err != nil {
			t.Fatal(err)
		}
		if v != nil {
			value = *v
		}
		if m != nil {
			mfa = *m
		}
		return value, mfa, raw
	}
	var auditBefore int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_logs`).Scan(&auditBefore); err != nil {
		t.Fatal(err)
	}
	check := func(stage string) {
		t.Helper()
		if v, mfa, _ := read(never); v != "true" || mfa != "true" {
			t.Errorf("%s: never chosen = %q (mfa %q), want true and mfa kept", stage, v, mfa)
		}
		if v, _, _ := read(noSection); v != "true" {
			t.Errorf("%s: no security section = %q, want true", stage, v)
		}
		if v, _, _ := read(otherSetting); v != "true" {
			t.Errorf("%s: only another opt-in turned off = %q, want true", stage, v)
		}
		if v, _, _ := read(turnedOff); v == "true" {
			t.Errorf("%s: turned off by a person, now %q, want kept off", stage, v)
		}
		if v, _, _ := read(alreadyOn); v != "true" {
			t.Errorf("%s: already on = %q", stage, v)
		}
		if _, _, raw := read(empty); raw != "{}" {
			t.Errorf("%s: empty settings were written: %s", stage, raw)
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
