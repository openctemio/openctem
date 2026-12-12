package postgres

import (
	"context"
	"database/sql"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Migration step_up_creation_default_sensitive_off turns the sensitive
// re-verification tier off for an organization that still carries the policy
// it was given at creation (critical 10 minutes, sensitive 1 hour, routine
// off) and never changed it (no tenant.step_up_policy_changed audit row of
// its own). Everything else stays as stored (docs/architecture/step-up-reauth.md).
func TestStepUpCreationDefaultMigration_DB(t *testing.T) {
	ctx := context.Background()
	dir := "../../../migrations"
	v := testdb.MigrationVersion(t, dir, "step_up_creation_default_sensitive_off")
	db := testdb.EmptyDatabase(t, "step_up_default")
	testdb.Migrate(t, db, dir, 0, v-1, false)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const (
		oldDefault = `{"critical":{"mode":"once_per_window","window":"10m"},"sensitive":{"mode":"once_per_window","window":"1h"},"routine":{"mode":"off"}}`
		migrated   = `{"critical":{"mode":"once_per_window","window":"10m"},"sensitive":{"mode":"off"},"routine":{"mode":"off"}}`
		other      = `{"critical":{"mode":"every_time"},"sensitive":{"mode":"once_per_window","window":"1h"},"routine":{"mode":"off"}}`
	)
	tenant := func(stepUp string) shared.ID {
		t.Helper()
		id := shared.NewID()
		settings := `{"security":{"mfa_required":true}}`
		if stepUp != "" {
			settings = `{"security":{"mfa_required":true,"step_up":` + stepUp + `}}`
		}
		exec(`INSERT INTO tenants (id, name, slug, settings) VALUES ($1, $2, $2, $3::jsonb)`, id.String(), "t-"+id.String(), settings)
		return id
	}
	policyChanged := func(tenantID shared.ID, resourceOnly bool) {
		t.Helper()
		tid := sql.NullString{String: tenantID.String(), Valid: !resourceOnly}
		exec(`INSERT INTO audit_logs (tenant_id, action, resource_type, resource_id) VALUES ($1, 'tenant.step_up_policy_changed', 'tenant', $2)`,
			tid, tenantID.String())
	}

	untouchedDefault := tenant(oldDefault) // never changed: migrates
	chosen := tenant(oldDefault)           // saved the same value deliberately
	policyChanged(chosen, false)
	chosenByResource := tenant(oldDefault) // the audit row names it as the resource only
	policyChanged(chosenByResource, true)
	different := tenant(other)
	absent := tenant("")
	// Another organization's audit row does not protect this one.
	neighbor := tenant(oldDefault)
	policyChanged(different, false)

	stored := func(id shared.ID) sql.NullString {
		t.Helper()
		var s sql.NullString
		if err := db.QueryRowContext(ctx, `SELECT (settings->'security'->'step_up')::text FROM tenants WHERE id = $1`, id.String()).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	equalJSON := func(got sql.NullString, want string) bool {
		t.Helper()
		if !got.Valid {
			return false
		}
		var eq bool
		if err := db.QueryRowContext(ctx, `SELECT $1::jsonb = $2::jsonb`, got.String, want).Scan(&eq); err != nil {
			t.Fatal(err)
		}
		return eq
	}
	check := func(round string) {
		t.Helper()
		for name, tc := range map[string]struct {
			id   shared.ID
			want string
		}{
			"old default, never changed":          {untouchedDefault, migrated},
			"old default of another organization": {neighbor, migrated},
			"old default with a change audit row": {chosen, oldDefault},
			"old default, audit row by resource":  {chosenByResource, oldDefault},
			"a different stored policy":           {different, other},
		} {
			if got := stored(tc.id); !equalJSON(got, tc.want) {
				t.Errorf("%s: %s: got %v, want %s", round, name, got, tc.want)
			}
		}
		if got := stored(absent); got.Valid {
			t.Errorf("%s: no stored policy must stay absent, got %s", round, got.String)
		}
		var mfa bool
		if err := db.QueryRowContext(ctx, `SELECT (settings->'security'->>'mfa_required')::boolean FROM tenants WHERE id = $1`, untouchedDefault.String()).Scan(&mfa); err != nil || !mfa {
			t.Errorf("%s: the other security settings must stay: mfa_required=%v err=%v", round, mfa, err)
		}
	}

	var auditBefore int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_logs`).Scan(&auditBefore); err != nil {
		t.Fatal(err)
	}
	testdb.Migrate(t, db, dir, v, v, false)
	check("up")
	testdb.Migrate(t, db, dir, v, v, false) // idempotent
	check("up again")
	var auditAfter int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_logs`).Scan(&auditAfter); err != nil {
		t.Fatal(err)
	}
	if auditAfter != auditBefore {
		t.Errorf("the migration wrote audit rows: %d before, %d after", auditBefore, auditAfter)
	}
	// Down is a no-op: the change cannot be told apart from a choice.
	testdb.Migrate(t, db, dir, v, v, true)
	check("down")
}
