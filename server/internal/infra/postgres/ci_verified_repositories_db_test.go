package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A repository counts as checked by CI only while a trust stands behind a run
// that was not from a fork, and only for its own organization.
func TestCIVerifiedRepositories(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewCIRunRepository(&DB{DB: db})
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	asset, trust := seedTestAsset(ctx, t, db, tenant), shared.NewID()
	if _, err := db.ExecContext(ctx, `INSERT INTO ci_trust_configs (id, tenant_id, name, provider, issuer, audience) VALUES ($1, $2, 'trust', 'github', $3, 'a')`,
		trust.String(), tenant.String(), cirun.GitHubIssuer); err != nil {
		t.Fatal(err)
	}
	names := func(tenant shared.ID) []string {
		t.Helper()
		got, err := repo.VerifiedRepositories(ctx, tenant, []shared.ID{asset, shared.NewID()})
		if err != nil {
			t.Fatal(err)
		}
		return got[asset]
	}
	p, _, err := repo.UpsertPipeline(ctx, &cirun.Pipeline{ID: shared.NewID(), TenantID: tenant, Provider: cirun.ProviderGitHub, Issuer: cirun.GitHubIssuer,
		ExternalRepoID: "1001", WorkflowPath: "scan.yml", RepositoryAssetID: asset, RepositoryName: "github.com/acme/api", CreatedAt: time.Now().UTC()},
		false, cirun.PipelineCaps{PerTenant: 3})
	if err != nil {
		t.Fatal(err)
	}
	if got := names(tenant); got != nil {
		t.Errorf("without a run and a trust: %v", got)
	}
	set := func(column, value string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `UPDATE ci_pipelines SET `+column+` = `+value+` WHERE tenant_id = $1 AND id = $2`, tenant.String(), p.ID.String()); err != nil {
			t.Fatal(err)
		}
	}
	set("first_run_at", "now()")
	if got := names(tenant); got != nil {
		t.Errorf("without a trust: %v", got)
	}
	set("trust_config_id", "'"+trust.String()+"'")
	if got := names(tenant); len(got) != 1 || got[0] != "github.com/acme/api" {
		t.Errorf("checked: %v", got)
	}
	if got := names(other); got != nil {
		t.Errorf("another organization: %v", got)
	}
	set("revoked_at", "now()")
	if got := names(tenant); got != nil {
		t.Errorf("a trust that was taken back: %v", got)
	}
}
