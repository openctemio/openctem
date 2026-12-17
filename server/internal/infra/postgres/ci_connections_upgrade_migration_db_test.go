package postgres

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Migration ci_connections_upgrade gives an all-projects CI connection the
// new defaults (every branch, new projects accepted) where nobody chose the
// old values, and keeps a value an audited edit chose
// (docs/architecture/ci-runner-identity.md, "Every project on this GitLab").
// Named connections, connections already saved with new_repositories and
// other tenants' audit rows change nothing; it writes no audit row and runs
// twice to the same result; its down changes nothing.
func TestCIConnectionsUpgradeMigration_DB(t *testing.T) {
	ctx := context.Background()
	dir := "../../../migrations"
	v := testdb.MigrationVersion(t, dir, "ci_connections_upgrade")
	db := testdb.EmptyDatabase(t, "ci_conn_upgrade")
	testdb.Migrate(t, db, dir, 0, v-1, false)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	newTenant := func() shared.ID {
		t.Helper()
		id := shared.NewID()
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, id.String(), "t-"+id.String())
		return id
	}
	tenant, other := newTenant(), newTenant()
	old := time.Now().Add(-48 * time.Hour).UTC()
	conn := func(tenantID shared.ID, rules string) shared.ID {
		t.Helper()
		id := shared.NewID()
		exec(`INSERT INTO ci_trust_configs (id, tenant_id, name, provider, issuer, audience, rules, created_at, updated_at)
			VALUES ($1, $2, $3, 'gitlab', 'https://gitlab.example.com', 'openctem:tenant:x', $4::jsonb, $5, $5)`,
			id.String(), tenantID.String(), "c-"+id.String(), rules, old)
		return id
	}
	// updated records an audited edit of the connection: rules before and after.
	updated := func(tenantID, configID shared.ID, before, after string) {
		t.Helper()
		changes := `{"before":{"config":{"name":"c","rules":` + before + `}},"after":{"config":{"name":"c","rules":` + after + `}}}`
		exec(`INSERT INTO audit_logs (tenant_id, action, resource_type, resource_id, changes)
			VALUES ($1, 'ci_trust_config.updated', 'ci_trust_config', $2, $3::jsonb)`, tenantID.String(), configID.String(), changes)
	}
	const (
		forced  = `{"all_repositories":true,"require_protected_ref":true,"notify_new_groups":true}`
		protOff = `{"all_repositories":true,"notify_new_groups":true}`
	)

	untouched := conn(tenant, forced) // created as all-projects, never edited
	// Edited (owners approved) without touching either switch.
	routine := conn(tenant, `{"all_repositories":true,"require_protected_ref":true,"owners":["acme"]}`)
	updated(tenant, routine, forced, `{"all_repositories":true,"require_protected_ref":true,"owners":["acme"]}`)
	// Protected-only turned off, then on again by a person: chosen.
	protChosen := conn(tenant, forced)
	updated(tenant, protChosen, forced, protOff)
	updated(tenant, protChosen, protOff, forced)
	// Switched to all projects from a named connection that had protected on.
	switchedWithProt := conn(tenant, `{"all_repositories":true,"require_protected_ref":true,"owners":["a"]}`)
	updated(tenant, switchedWithProt, `{"owners":["a"],"require_protected_ref":true}`, `{"all_repositories":true,"require_protected_ref":true,"owners":["a"]}`)
	// Switched to all projects from a named connection without it: forced.
	switchedForced := conn(tenant, `{"all_repositories":true,"require_protected_ref":true,"owners":["b"]}`)
	updated(tenant, switchedForced, `{"owners":["b"]}`, `{"all_repositories":true,"require_protected_ref":true,"owners":["b"]}`)
	// Admit new projects turned on, then off again: holding was chosen.
	holdChosen := conn(tenant, forced)
	updated(tenant, holdChosen, forced, `{"all_repositories":true,"require_protected_ref":true,"admit_new_repositories":true}`)
	updated(tenant, holdChosen, `{"all_repositories":true,"require_protected_ref":true,"admit_new_repositories":true}`, forced)
	// Admit new projects chosen on: accepting.
	admitOn := conn(tenant, `{"all_repositories":true,"admit_new_repositories":true}`)
	updated(tenant, admitOn, protOff, `{"all_repositories":true,"admit_new_repositories":true}`)
	// Already saved with the new switch: kept exactly.
	saved := conn(tenant, `{"all_repositories":true,"require_protected_ref":true,"new_repositories":"hold"}`)
	// A named GitLab connection created with the wizard's protected default:
	// every branch now; its lists stay.
	named := conn(tenant, `{"owners":["acme"],"require_protected_ref":true}`)
	// A named connection whose protected switch an edit turned on: chosen.
	namedChosen := conn(tenant, `{"owners":["acme"],"require_protected_ref":true}`)
	updated(tenant, namedChosen, `{"owners":["acme"]}`, `{"owners":["acme"],"require_protected_ref":true}`)
	// A GitHub connection keeps protected (it works through environments).
	github := shared.NewID()
	exec(`INSERT INTO ci_trust_configs (id, tenant_id, name, provider, issuer, audience, rules, created_at, updated_at)
		VALUES ($1, $2, 'gh', 'github', 'https://token.actions.githubusercontent.com', 'a', $3::jsonb, $4, $4)`,
		github.String(), tenant.String(), `{"owners":["acme"],"environments":["prod"],"require_protected_ref":true}`, old)
	// Another tenant's audit row naming this connection's id protects nothing.
	neighbor := conn(tenant, forced)
	updated(other, neighbor, forced, protOff)

	rules := func(id shared.ID) map[string]any {
		t.Helper()
		var raw []byte
		if err := db.QueryRowContext(ctx, `SELECT rules FROM ci_trust_configs WHERE id = $1`, id.String()).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		m := map[string]any{}
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	check := func(round string) {
		t.Helper()
		for name, tc := range map[string]struct {
			id   shared.ID
			prot bool
			mode any
		}{
			"untouched":                            {untouched, false, "accept"},
			"routine edit":                         {routine, false, "accept"},
			"protected chosen":                     {protChosen, true, "accept"},
			"switched with protected on before":    {switchedWithProt, true, "accept"},
			"switched, protected forced":           {switchedForced, false, "accept"},
			"hold chosen":                          {holdChosen, false, "hold"},
			"admit chosen on":                      {admitOn, false, "accept"},
			"saved with new_repositories":          {saved, true, "hold"},
			"named connection, wizard default":     {named, false, nil},
			"named connection, protected chosen":   {namedChosen, true, nil},
			"github connection":                    {github, true, nil},
			"another tenant's audit row (ignored)": {neighbor, false, "accept"},
		} {
			r := rules(tc.id)
			prot, _ := r["require_protected_ref"].(bool)
			if prot != tc.prot || r["new_repositories"] != tc.mode {
				t.Errorf("%s: %s: rules %v, want protected %v new_repositories %v", round, name, r, tc.prot, tc.mode)
			}
		}
		if r := rules(routine); len(r["owners"].([]any)) != 1 || r["notify_new_groups"] != nil {
			t.Errorf("%s: other rules must stay: %v", round, r)
		}
		if r := rules(holdChosen); r["notify_new_groups"] != true {
			t.Errorf("%s: other rules must stay: %v", round, r)
		}
	}
	updatedAt := func(id shared.ID) time.Time {
		t.Helper()
		var at time.Time
		if err := db.QueryRowContext(ctx, `SELECT updated_at FROM ci_trust_configs WHERE id = $1`, id.String()).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	var auditBefore int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_logs`).Scan(&auditBefore); err != nil {
		t.Fatal(err)
	}
	testdb.Migrate(t, db, dir, v, v, false)
	check("up")
	if !updatedAt(untouched).After(old) {
		t.Error("a changed connection keeps its updated_at: a form opened before would write the old rules back")
	}
	if updatedAt(github).After(old.Add(time.Second)) || updatedAt(namedChosen).After(old.Add(time.Second)) {
		t.Error("a connection that keeps its rules was touched")
	}
	if r := rules(named); len(r["owners"].([]any)) != 1 || r["all_repositories"] != nil {
		t.Errorf("a named connection's lists must stay: %v", r)
	}
	if updatedAt(saved).After(old.Add(time.Second)) {
		t.Error("a connection saved with new_repositories was touched")
	}
	testdb.Migrate(t, db, dir, v, v, false) // idempotent
	check("up again")
	var auditAfter int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_logs`).Scan(&auditAfter); err != nil {
		t.Fatal(err)
	}
	if auditAfter != auditBefore {
		t.Errorf("the migration wrote audit rows: %d before, %d after", auditBefore, auditAfter)
	}
	testdb.Migrate(t, db, dir, v, v, true) // down: no-op
	check("down")
}
