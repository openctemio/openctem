package postgres

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Migration ci_block_identity gives blocks made before it their ids from
// what the database knows, only when that names one project; the others wait
// for the next refused run. A group takes the ids last seen in it when it
// was blocked. Other configurations and organizations give nothing, and it
// runs down and up again.
func TestCIBlockIdentityMigration_DB(t *testing.T) {
	ctx := context.Background()
	dir := "../../../migrations"
	v := testdb.MigrationVersion(t, dir, "ci_block_identity")
	db := testdb.EmptyDatabase(t, "ci_block_identity")
	testdb.Migrate(t, db, dir, 0, v-1, false)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const issuer = "https://git.example.com"
	newTenant := func() string {
		id := shared.NewID().String()
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, id, "t-"+id)
		return id
	}
	conn := func(tenant string) string {
		id := shared.NewID().String()
		exec(`INSERT INTO ci_trust_configs (id, tenant_id, name, provider, issuer, audience, rules)
			VALUES ($1, $2, $3, 'gitlab', $4, 'aud', '{"all_repositories":true}')`, id, tenant, "c-"+id, issuer)
		return id
	}
	asset := func(tenant, name, repoID string) string {
		id := shared.NewID().String()
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'repository')`, id, tenant, name)
		exec(`INSERT INTO asset_repositories (asset_id, repo_id) VALUES ($1, NULLIF($2, ''))
			ON CONFLICT (asset_id) DO UPDATE SET repo_id = EXCLUDED.repo_id`, id, repoID)
		return id
	}
	pipeline := func(tenant, cfg, assetID, path, repoID string) string {
		id := shared.NewID().String()
		exec(`INSERT INTO ci_pipelines (id, tenant_id, provider, issuer, external_repo_id, workflow_path, repository_asset_id, trust_config_id, repository_name)
			VALUES ($1, $2, 'gitlab', $3, $4, 'a.yml', $5, $6, $7)`, id, tenant, issuer, repoID, assetID, cfg, path)
		return id
	}
	run := func(tenant, cfg, assetID, pipelineID, path string) {
		exec(`INSERT INTO ci_runs (id, tenant_id, trust_config_id, repository_asset_id, provider, issuer, repository, pipeline_id)
			VALUES ($1, $2, $3, $4, 'gitlab', $5, $6, $7)`, shared.NewID().String(), tenant, cfg, assetID, issuer, path, pipelineID)
	}
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	block := func(tenant, cfg, kind, name, group string) {
		exec(`INSERT INTO ci_trust_new_repositories (tenant_id, config_id, kind, name, group_name, state, first_seen, last_seen, count, decided_by, decided_at)
			VALUES ($1, $2, $3, $4, $5, 'blocked', $6, $6, 0, 'a@example.com', $6)`, tenant, cfg, kind, name, group, t0)
	}
	accepted := func(tenant, cfg, name, group, projectID, nsID string, first, last time.Time) {
		exec(`INSERT INTO ci_trust_new_repositories (tenant_id, config_id, kind, name, group_name, state, first_seen, last_seen, decided_by, decided_at,
			project_id, namespace_path, namespace_id) VALUES ($1, $2, 'project', $3, $4, 'approved', $5, $6, 'automatic', $5, $7, $4, $8)`,
			tenant, cfg, name, group, first, last, projectID, nsID)
	}
	tenant, other := newTenant(), newTenant()
	cfg, cfg2, otherCfg := conn(tenant), conn(tenant), conn(other)

	// Its pipeline still has the path; mixed case in the host's spelling.
	block(tenant, cfg, "project", "shop/pipe", "shop")
	pipeline(tenant, cfg, asset(tenant, "git.example.com/shop/pipe", ""), "Shop/Pipe", "11")
	// Renamed since: only an old run has the path.
	block(tenant, cfg, "project", "shop/run", "shop")
	a := asset(tenant, "git.example.com/shop/run-2", "")
	run(tenant, cfg, a, pipeline(tenant, cfg, a, "shop/run-2", "12"), "shop/run")
	// Only the asset knows the id.
	block(tenant, cfg, "project", "shop/asset", "shop")
	asset(tenant, "git.example.com/shop/asset", "13")
	// Two projects used the path: no guess.
	block(tenant, cfg, "project", "shop/two", "shop")
	a = asset(tenant, "git.example.com/shop/two", "")
	pipeline(tenant, cfg, a, "shop/two", "14")
	run(tenant, cfg, a, pipeline(tenant, cfg, a, "shop/elsewhere", "15"), "shop/two")
	// Known to another configuration and to another organization only.
	block(tenant, cfg, "project", "shop/foreign", "shop")
	a = asset(tenant, "other.example.com/shop/foreign", "")
	pipeline(tenant, cfg2, a, "shop/foreign", "16")
	pipeline(other, otherCfg, asset(other, "git.example.com/shop/foreign", "17"), "shop/foreign", "17")
	// Nothing knows it.
	block(tenant, cfg, "project", "shop/never", "shop")

	before, after := t0.Add(-time.Hour), t0.Add(time.Hour)
	block(tenant, cfg, "group", "tools", "tools")
	accepted(tenant, cfg, "tools/x", "tools", "21", "900", before, before)
	// Moved out before the block: the other group's.
	accepted(tenant, cfg, "tools/gone", "tools", "22", "900", before.Add(-time.Hour), before.Add(-time.Hour))
	accepted(tenant, cfg, "retail/gone", "retail", "22", "700", before, after)
	// Renamed after the block: still the group's.
	accepted(tenant, cfg, "kit/x", "kit", "21", "900", after, after)
	block(tenant, cfg, "group", "empty", "empty")

	check := func(what string) {
		t.Helper()
		for name, want := range map[string]string{"shop/pipe": "11", "shop/run": "12", "shop/asset": "13", "shop/two": "", "shop/foreign": "", "shop/never": ""} {
			var got string
			if err := db.QueryRowContext(ctx, `SELECT project_id FROM ci_trust_new_repositories WHERE config_id = $1 AND kind = 'project' AND name = $2`, cfg, name).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Errorf("%s: %s has project id %q, want %q", what, name, got, want)
			}
		}
		for name, want := range map[string][2]string{"tools": {"21", "900"}, "empty": {"", ""}} {
			var projects, namespaces []string
			if err := db.QueryRowContext(ctx, `SELECT known_project_ids, known_namespace_ids FROM ci_trust_new_repositories
				WHERE config_id = $1 AND kind = 'group' AND name = $2`, cfg, name).Scan(pq.Array(&projects), pq.Array(&namespaces)); err != nil {
				t.Fatal(err)
			}
			one := func(ids []string) string {
				if len(ids) == 0 {
					return ""
				}
				if len(ids) > 1 {
					t.Errorf("%s: group %s has %v", what, name, ids)
				}
				return ids[0]
			}
			if one(projects) != want[0] || one(namespaces) != want[1] {
				t.Errorf("%s: group %s has projects %v and namespaces %v, want %v", what, name, projects, namespaces, want)
			}
		}
	}
	testdb.Migrate(t, db, dir, v-1, v, false)
	check("up")
	// What the upgrade reports: six blocked projects, three without an id;
	// two blocked groups, one of which nothing was seen in.
	if got, want := blockNotice(t, db, filepath.Join(dir, "20261224175328_ci_block_identity.up.sql")),
		"ci blocks: 6 projects (3 take their id from the next refused run), 2 groups (1 likewise)"; got != want {
		t.Errorf("notice %q, want %q", got, want)
	}
	testdb.Migrate(t, db, dir, v-1, v, true)
	testdb.Migrate(t, db, dir, v-1, v, false)
	check("up again")
}

// blockNotice runs the counting block of the migration file and returns its
// notice.
func blockNotice(t *testing.T, db *sql.DB, file string) (notice string) {
	t.Helper()
	raw, err := os.ReadFile(file) //nolint:gosec // G304: a fixed migration file
	if err != nil {
		t.Fatal(err)
	}
	_, count, ok := strings.Cut(string(raw), "DO $$")
	if !ok {
		t.Fatal("the migration counts nothing")
	}
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.Raw(func(dc any) error {
		c, ok := dc.(driver.Conn)
		if !ok {
			return fmt.Errorf("unexpected connection %T", dc)
		}
		pq.SetNoticeHandler(c, func(e *pq.Error) { notice = e.Message })
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, "DO $$"+count); err != nil {
		t.Fatal(err)
	}
	t.Log(notice)
	return notice
}
