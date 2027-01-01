package integration

// The scan approval hold: only an organization the platform kept off against
// its owner's stricter choice is held, for 14 days; running the migration
// again after a rollback gives the same. Runs as the schema owner in a
// rolled-back transaction.

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
)

func TestMigrationScanApprovalHold(t *testing.T) {
	appDB := openLifecycleDB(t)
	ctx := context.Background()
	type org struct {
		name, mode, override string
		held                 map[string]bool // by platform default
	}
	orgs := []org{
		{"strict, kept off", "strict", "off", map[string]bool{"": true, "off": true, "on": true}},
		{"on, kept off", "on", "off", map[string]bool{"": true, "off": true, "on": true}},
		{"off, kept off", "off", "off", nil},
		{"never chose, kept off", "", "off", nil},
		{"strict, follows the default", "strict", "", map[string]bool{"off": true}},
		{"strict, decides itself", "strict", "tenant_controlled", nil},
		{"strict, at least on", "strict", "on", nil},
	}
	ids := make([]string, len(orgs))
	for i := range orgs {
		ids[i] = seedLifecycleTenant(ctx, t, appDB).String()
	}

	db, err := sql.Open("postgres", testdb.MigratorURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	file := func(dir string) string {
		t.Helper()
		m, err := filepath.Glob("../../migrations/*_scan_approval_hold." + dir + ".sql")
		if err != nil || len(m) != 1 {
			t.Fatalf("migration file: %v %v", m, err)
		}
		b, err := os.ReadFile(m[0])
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for i, o := range orgs {
		exec(`UPDATE tenants SET scan_approval_policy = NULLIF($2, ''),
			settings = jsonb_set(COALESCE(settings, '{}'), '{scan_governance}', CASE WHEN $3 = '' THEN '{}' ELSE jsonb_build_object('mode', $3::text) END)
			WHERE id = $1`, ids[i], o.override, o.mode)
	}
	for _, def := range []string{"", "off", "on"} {
		exec(`DELETE FROM platform_settings WHERE key = 'scan_approval_policy'`)
		if def != "" {
			exec(`INSERT INTO platform_settings (key, value) VALUES ('scan_approval_policy', jsonb_build_object('mode', $1::text))`, def)
		}
		exec(file("down"))
		exec(file("up"))
		for i, o := range orgs {
			var held, fortnight bool
			var stored sql.NullString
			if err := tx.QueryRowContext(ctx, `SELECT scan_approval_held_until IS NOT NULL,
					COALESCE(scan_approval_held_until = now() + interval '14 days', false), scan_approval_policy
				FROM tenants WHERE id = $1`, ids[i]).Scan(&held, &fortnight, &stored); err != nil {
				t.Fatal(err)
			}
			if held != o.held[def] || fortnight != held {
				t.Errorf("default %q, %s: held %v (14 days %v), want %v", def, o.name, held, fortnight, o.held[def])
			}
			if stored.String != o.override {
				t.Errorf("default %q, %s: the stored policy became %q", def, o.name, stored.String)
			}
		}
	}
}
