package postgres

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// With many pentest findings and validations the hidden commands are hashed
// once, not read again for every command.
func TestVisibleFindingCommand_HashesTheHiddenOnes_DB(t *testing.T) {
	f := newRunTasksFixture(t)
	campaign, asset := shared.NewID().String(), shared.NewID().String()
	for _, x := range []struct {
		q    string
		args []any
	}{
		{`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'engagement')`, []any{campaign, f.tenant.String()}},
		{`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'pentested.example.net', 'subdomain')`, []any{asset, f.tenant.String()}},
		{`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, pentest_campaign_id)
			SELECT md5($1::text || g)::uuid, $1::uuid, $2, 'pentest', 't', 'm', 'high', md5($1::text || g), 'in_review', $3 FROM generate_series(1, 20000) g`,
			[]any{f.tenant.String(), asset, campaign}},
		{`INSERT INTO commands (id, tenant_id, type, status, payload)
			SELECT gen_random_uuid(), $1::uuid, 'validate', 'completed', jsonb_build_object('finding_id', md5($1::text || g)::uuid) FROM generate_series(1, 20000) g`,
			[]any{f.tenant.String()}},
	} {
		if _, err := f.db.ExecContext(f.ctx, x.q, x.args...); err != nil {
			t.Fatal(err)
		}
	}
	// Only the owner of the tables gets statistics; for another role it is a warning.
	if _, err := testdb.OpenMigrator(t).ExecContext(f.ctx, `ANALYZE findings; ANALYZE commands`); err != nil {
		t.Fatal(err)
	}
	var known int
	if err := f.db.QueryRowContext(f.ctx, `SELECT count(DISTINCT tablename) FROM pg_stats WHERE tablename IN ('findings', 'commands') AND attname = 'tenant_id'`).Scan(&known); err != nil || known != 2 {
		t.Fatalf("statistics of %d tables, %v", known, err)
	}
	rows, err := f.db.QueryContext(f.ctx, `EXPLAIN SELECT count(*) FROM commands c WHERE c.tenant_id = $1::uuid AND `+
		visibleFindingCommandSQL("c", "$1::uuid", "$2::uuid"), f.tenant.String(), shared.NewID().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.String(), "hashed SubPlan") {
		t.Errorf("the hidden commands are read again for every command:\n%s", plan.String())
	}
}
