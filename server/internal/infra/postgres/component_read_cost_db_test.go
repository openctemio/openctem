package postgres

import (
	"context"
	"database/sql"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/component"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// The rows the components pages read grow with the findings and links of the
// package, never with their product, and not with the findings of the whole
// organization for each link.
//
// DB-gated: needs DATABASE_URL pointing at a scratch database.
func TestComponentPages_RowsRead(t *testing.T) {
	// Large enough that the planner tells an index on all columns of a key from
	// one on the first, also without statistics.
	const assets, others = 2000, 4 // others: findings of another package on every asset
	ctx := context.Background()
	db := openGroupsDB(t)
	tenant := seedTestTenant(ctx, t, db)
	product, version := testdb.SeedPackageVersion(t, db, tenant.String(), "pkg:npm/cost-"+shared.NewID().String()+"@1.0.0")
	otherProduct, otherVersion := testdb.SeedPackageVersion(t, db, tenant.String(), "pkg:npm/other-"+shared.NewID().String()+"@1.0.0")
	user := shared.NewID()
	mustExec(t, db, `INSERT INTO users (id, email, name) VALUES ($1::uuid, $1::text || '@example.com', 'cost')`, user.String())
	mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type)
		SELECT gen_random_uuid(), $1::uuid, 'cost-' || i, 'repository' FROM generate_series(1, $2::int) i`, tenant.String(), assets)
	defer func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, user.String()) }()
	mustExec(t, db, `INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type)
		SELECT $1::uuid, tenant_id, id, 'secondary' FROM assets WHERE tenant_id = $2::uuid`, user.String(), tenant.String())
	for _, p := range []struct {
		product, version string
		findings         int
	}{{product, version, 1}, {otherProduct, otherVersion, others}} {
		mustExec(t, db, `INSERT INTO asset_software (tenant_id, asset_id, product_id, software_version_id, location, source, confidence)
			SELECT tenant_id, id, $2::uuid, $3::uuid, 'package-lock.json', 'package', 100 FROM assets WHERE tenant_id = $1::uuid`,
			tenant.String(), p.product, p.version)
		mustExec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, component_id, source, tool_name, message, title, severity, fingerprint, status, finding_type, cve_id)
			SELECT gen_random_uuid(), a.tenant_id, a.id, $2::uuid, 'sca', 'trivy', 'm', 't', 'high', a.id::text || $2::text || g, 'new', 'vulnerability', 'CVE-2031-' || (10000 + g)
			FROM assets a, generate_series(1, $3::int) g WHERE a.tenant_id = $1::uuid`, tenant.String(), p.version, p.findings)
	}
	// The member sees more assets than use the package.
	mustExec(t, db, `WITH more AS (INSERT INTO assets (id, tenant_id, name, asset_type)
			SELECT gen_random_uuid(), $2::uuid, 'more-' || i, 'repository' FROM generate_series(1, $3::int) i RETURNING id, tenant_id)
		INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) SELECT $1::uuid, tenant_id, id, 'secondary' FROM more`,
		user.String(), tenant.String(), 2*assets)
	// The guard does not see an index on the organization alone in the join of
	// links and assets (linkAssetJoin): only a timed run on 20,000 assets did.
	tables := []string{"asset_software", "assets", "findings", "user_accessible_assets"}
	// Links times findings would be 20 million. The list reads twice, for the
	// count and for the page.
	const limit = 100 * assets
	pid := shared.MustIDFromString(product)
	admin := shared.WithFindingViewer(ctx, shared.FindingViewer{Admin: true})
	member := shared.WithFindingViewer(ctx, shared.FindingViewer{UserID: user})
	for _, c := range []struct {
		name  string
		ctx   context.Context
		scope *shared.DataScope
		mem   string
	}{
		{"administrator", admin, nil, "4MB"},
		{"member", member, &shared.DataScope{TenantID: tenant, UserID: user}, "4MB"},
		// Stands for a member of several 100,000 assets under the default work_mem.
		{"member whose assets do not fit in memory", member, &shared.DataScope{TenantID: tenant, UserID: user}, "64kB"},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, r := range []struct {
				name  string
				limit int
				read  func(tx *sql.Tx) (ok bool, err error)
			}{
				{"versions", limit, func(tx *sql.Tx) (bool, error) {
					got, err := listVersions(c.ctx, tx, tenant, pid, c.scope)
					return len(got) == 1 && got[0].Upgrade != nil && got[0].Assets == assets && got[0].OpenFindings == assets, err
				}},
				{"vulnerabilities", limit, func(tx *sql.Tx) (bool, error) {
					got, err := listPackageVulnerabilities(c.ctx, tx, tenant, pid, false, c.scope, pagination.New(1, 20))
					return len(got.Data) == 1 && got.Data[0].OpenFindingCount == assets, err
				}},
				{"package", limit, func(tx *sql.Tx) (bool, error) {
					got, err := getPackage(c.ctx, tx, tenant, pid, c.scope)
					return got != nil && got.OpenFindings == assets && got.NotInUseFindings == 0, err
				}},
				{"list", 2 * limit, func(tx *sql.Tx) (bool, error) {
					got, err := listPackages(c.ctx, tx, component.Filter{TenantID: tenant, Scope: c.scope}, pagination.New(1, 20))
					return got.Total == 2, err
				}},
				{"SBOM export", limit, func(tx *sql.Tx) (bool, error) {
					got, err := listSBOMEntries(c.ctx, tx, tenant, nil, c.scope, 10)
					return len(got) == 2 && got[0].VulnerabilityCount+got[1].VulnerabilityCount == 1+others, err
				}},
			} {
				t.Run(r.name, func(t *testing.T) {
					atMostRowsRead(ctx, t, r.limit, tables, func(tx *sql.Tx) error {
						if _, err := tx.ExecContext(ctx, `SELECT set_config('work_mem', $1, true)`, c.mem); err != nil {
							return err
						}
						ok, err := r.read(tx)
						if err == nil && !ok {
							t.Error("wrong answer")
						}
						return err
					})
				})
			}
		})
	}

	// A member of few assets reads the links and findings of those assets, not
	// of the whole organization.
	t.Run("member of few assets", func(t *testing.T) {
		const few = 5
		one := shared.NewID()
		mustExec(t, db, `INSERT INTO users (id, email, name) VALUES ($1::uuid, $1::text || '@example.com', 'few')`, one.String())
		defer func() { _, _ = db.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, one.String()) }()
		mustExec(t, db, `INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type)
			SELECT $1::uuid, tenant_id, id, 'secondary' FROM assets WHERE tenant_id = $2::uuid AND name LIKE 'cost-%' ORDER BY name LIMIT $3`,
			one.String(), tenant.String(), few)
		fctx := shared.WithFindingViewer(ctx, shared.FindingViewer{UserID: one})
		filter := component.Filter{TenantID: tenant, Scope: &shared.DataScope{TenantID: tenant, UserID: one}}
		// Two links and five findings an asset, for the count and again for the
		// page. Without statistics, at most every row of the organization once.
		const anAsset = 2 * (2 + 1 + others)
		atMostRowsReadEach(ctx, t, few*anAsset, assets*anAsset, []string{"asset_software", "findings"}, func(tx *sql.Tx) error {
			got, err := listPackages(fctx, tx, filter, pagination.New(1, 20))
			if err == nil && (got.Total != 2 || got.Data[0].OpenFindings+got.Data[1].OpenFindings != few*(1+others)) {
				t.Errorf("wrong answer: %+v", got)
			}
			return err
		})
	})
}
