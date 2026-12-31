package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The finding that stays gets the reviewer of the one merged into it when it
// has none. A pentest finding gives and gets none: its campaign has them.
func TestReviewer_Merge_DB(t *testing.T) {
	db, ctx := openSensorDB(t), context.Background()
	tenant, asset, ann, bob := shared.NewID().String(), shared.NewID().String(), shared.NewID().String(), shared.NewID().String()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO tenants (id, name, slug) VALUES ($1::uuid, 'rm', 'rm-'||$1::text)`, tenant)
	exec(`INSERT INTO users (id, email, name) VALUES ($1::uuid, $1::text||'@rm.test', 'Ann'), ($2::uuid, $2::text||'@rm.test', 'Bob')`, ann, bob)
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM findings WHERE tenant_id = $1`, tenant)
		_, _ = db.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, tenant)
		_, _ = db.ExecContext(ctx, `DELETE FROM users WHERE id IN ($1, $2)`, ann, bob)
	})
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type, status) VALUES ($1, $2, 'rm.example.com', 'subdomain', 'active')`, asset, tenant)
	add := func(source string, reviewer any) string {
		id := shared.NewID().String()
		exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, fingerprint, reviewer_id, reviewer_at)
			VALUES ($1::uuid, $2, $3, $4, 'tool', 'msg', 'high', 'new', 'rm-'||$1::text, $5::uuid, CASE WHEN $5::uuid IS NOT NULL THEN now() END)`,
			id, tenant, asset, source, reviewer)
		return id
	}
	for _, c := range []struct {
		name, stays, goes string
		own               any
		want              string
		entries           int
	}{
		{"nobody yet", "dast", "dast", nil, ann, 1},
		{"has its own", "dast", "dast", bob, bob, 0},
		{"a pentest finding stays", "pentest", "dast", nil, "", 0},
		{"a pentest finding goes", "dast", "pentest", nil, "", 0},
	} {
		stays, goes := add(c.stays, c.own), add(c.goes, ann)
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := inheritReviewer(ctx, tx, tenant, stays, goes); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		var got string
		var entries int
		if err := db.QueryRowContext(ctx, `SELECT COALESCE(reviewer_id::text, ''),
			(SELECT COUNT(*) FROM finding_activities a WHERE a.finding_id = f.id AND a.activity_type = 'reviewer_set')
			FROM findings f WHERE f.id = $1`, stays).Scan(&got, &entries); err != nil {
			t.Fatal(err)
		}
		if got != c.want || entries != c.entries {
			t.Errorf("%s: reviewer %q with %d entries, want %q with %d", c.name, got, entries, c.want, c.entries)
		}
	}
}
