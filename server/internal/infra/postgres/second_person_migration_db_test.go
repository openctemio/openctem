package postgres_test

// The second person settings migration on real rows: a saved strict level
// comes out as explicit switches, everything else is left alone, and running
// it again changes nothing. Requires DATABASE_URL.

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestSecondPersonSettingsMigration(t *testing.T) {
	ctx := context.Background()
	const dir = "../../../migrations"
	db := testdb.EmptyDatabase(t, "second_person")
	version := testdb.MigrationVersion(t, dir, "second_person_settings")
	testdb.Migrate(t, db, dir, 0, version-1, false)

	seed := func(settings string) string {
		t.Helper()
		id := shared.NewID().String()
		if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, name, slug, settings) VALUES ($1,'M',$2,$3::jsonb)`,
			id, "sp-"+id, settings); err != nil {
			t.Fatalf("seed tenant %s: %v", settings, err)
		}
		return id
	}
	source := func(tenant, policy string) {
		t.Helper()
		slug := "s" + shared.NewID().String()[24:]
		if _, err := db.ExecContext(ctx, `
			INSERT INTO content_sources (scope, tenant_id, slug, rule_namespace, name, kind, origin, promotion_policy)
			VALUES ('tenant', $1, $2, $2, 'Rules', 'semgrep-rules', 'upload', $3)`, tenant, slug, policy); err != nil {
			t.Fatalf("seed source: %v", err)
		}
	}

	all := `{"asset_owner":true,"ai_requests":true,"verify_fix":true,"bulk_limit":true}`
	cases := map[string]struct {
		settings, policy, want string
	}{
		"fp all":               {`{"finding_approvals":{"fp_approval":"all"}}`, "", all},
		"accept high":          {`{"finding_approvals":{"accept_approval":"high_and_above"}}`, "", all},
		"lowering still waits": {`{"finding_approvals":{"fp_approval":"all","pending_fp_approval":"off","pending_fp_approval_at":"2999-01-01T00:00:00Z"}}`, "", all},
		"lowering has matured": {`{"finding_approvals":{"fp_approval":"all","pending_fp_approval":"off","pending_fp_approval_at":"2000-01-01T00:00:00Z"}}`, "", ""},
		"saved off":            {`{"finding_approvals":{"fp_approval":"off","accept_approval":"off"}}`, "", ""},
		"never saved":          {`{}`, "", ""},
		"review source":        {`{}`, "review", `{"content_source":true}`},
		"auto source":          {`{}`, "auto", ""},
		"strict and review": {`{"finding_approvals":{"fp_approval":"all"}}`, "review",
			`{"asset_owner":true,"ai_requests":true,"verify_fix":true,"bulk_limit":true,"content_source":true}`},
		"already chosen off": {`{"finding_approvals":{"fp_approval":"all"},"second_person":{"asset_owner":false}}`, "",
			`{"asset_owner":false,"ai_requests":true,"verify_fix":true,"bulk_limit":true}`},
		"unreadable section": {`{"finding_approvals":{"fp_approval":"all"},"second_person":"broken"}`, "", `"broken"`},
	}
	ids := map[string]string{}
	for name, c := range cases {
		ids[name] = seed(c.settings)
		if c.policy != "" {
			source(ids[name], c.policy)
		}
	}

	read := func(id, path string) string {
		t.Helper()
		var v []byte
		if err := db.QueryRowContext(ctx, `SELECT COALESCE((settings `+path+`)::text, '') FROM tenants WHERE id=$1`, id).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return string(v)
	}
	same := func(a, b string) bool {
		if a == "" || b == "" {
			return a == b
		}
		var x, y any
		if json.Unmarshal([]byte(a), &x) != nil || json.Unmarshal([]byte(b), &y) != nil {
			return false
		}
		return reflect.DeepEqual(x, y)
	}
	before := map[string]string{}
	for name, id := range ids {
		before[name] = read(id, "-> 'finding_approvals'")
	}

	up, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("%d_second_person_settings.up.sql", version)))
	if err != nil {
		t.Fatal(err)
	}
	testdb.Migrate(t, db, dir, version, version, false)
	first := map[string]string{}
	for name, c := range cases {
		if got := read(ids[name], "-> 'second_person'"); !same(got, c.want) {
			t.Errorf("%s: second_person = %s, want %s", name, got, c.want)
		}
		if got := read(ids[name], "-> 'finding_approvals'"); got != before[name] {
			t.Errorf("%s: finding_approvals changed: %s -> %s", name, before[name], got)
		}
		first[name] = read(ids[name], "")
	}

	// Twice: nothing moves.
	if _, err := db.ExecContext(ctx, string(up)); err != nil {
		t.Fatalf("second run: %v", err)
	}
	for name, id := range ids {
		if got := read(id, ""); got != first[name] {
			t.Errorf("%s: a second run changed the settings: %s -> %s", name, first[name], got)
		}
	}

	testdb.Migrate(t, db, dir, version, version, true)
	testdb.Migrate(t, db, dir, version, math.MaxInt, false)
}
