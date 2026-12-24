package postgres

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Where a repository was scanned, and the newest result of a pipeline, when
// the default branch has none. Requires DATABASE_URL.
func TestOtherBranchScansAndVerdicts(t *testing.T) {
	ctx := context.Background()
	f := newBranchOnlyFixture(ctx, t)
	repo := NewCIRunRepository(&DB{DB: f.db})
	pipe := func(asset shared.ID) shared.ID {
		t.Helper()
		p, _, err := repo.UpsertPipeline(ctx, &cirun.Pipeline{ID: shared.NewID(), TenantID: f.tenant, Provider: cirun.ProviderGitLab,
			Issuer: "https://gitlab.example.com", ExternalRepoID: asset.String(), WorkflowPath: ".gitlab-ci.yml", RepositoryAssetID: asset,
			RepositoryName: "gitlab.example.com/acme/x"}, false, cirun.PipelineCaps{})
		if err != nil {
			t.Fatal(err)
		}
		return p.ID
	}
	f.exec(ctx, t, `UPDATE repository_branches SET default_source = 'provider' WHERE id = $1`, f.main.String())
	named, unknown := pipe(f.repo), pipe(f.noDefaultRepo) // default main known; none known
	// The scan's tools are found in the catalogue: the platform's and the
	// organization's own, never another organization's.
	mine, theirs := "sast-"+shared.NewID().String(), "all-"+shared.NewID().String()
	f.exec(ctx, t, `INSERT INTO tools (id, tenant_id, name, display_name, capabilities) VALUES ($1, $2, $3, $3, ARRAY['sast'])`,
		shared.NewID().String(), f.tenant.String(), mine)
	f.exec(ctx, t, `INSERT INTO tools (id, tenant_id, name, display_name, capabilities) VALUES ($1, $2, $3, $3, ARRAY['sca', 'secrets', 'iac'])`,
		shared.NewID().String(), seedTestTenant(ctx, t, f.db).String(), theirs)
	tools := `[{"name":"` + strings.ToUpper(mine) + `"},{"name":"` + theirs + `"}]`
	minute := 0
	run := func(asset, pipeline shared.ID, event, branch, verdict string, fork bool) {
		t.Helper()
		minute++
		f.exec(ctx, t, `INSERT INTO ci_runs (id, tenant_id, provider, issuer, repository, repository_asset_id, pipeline_id, branch, event,
				fork, verdict, tools, status, reports_count, created_at)
			VALUES ($1, $2, 'gitlab', 'https://gitlab.example.com', 'gitlab.example.com/acme/x', $3, $4, $5, $6, $7, $8, $9::jsonb, 'evaluated', 1,
				NOW() - INTERVAL '1 day' + make_interval(mins => $10))`,
			shared.NewID().String(), f.tenant.String(), asset.String(), pipeline.String(), branch, event, fork, verdict, tools, minute)
	}
	run(f.repo, named, "push", "develop", "pass", false)
	run(f.repo, named, "push", "main", "pass", false) // the default branch itself is never "other"
	run(f.noDefaultRepo, unknown, "push", "master", "fail", false)
	run(f.noDefaultRepo, unknown, "push", "evil", "pass", true) // a fork's

	ids := []shared.ID{f.repo, f.noDefaultRepo}
	scans, err := repo.OtherBranchScans(ctx, f.tenant, ids)
	if err != nil {
		t.Fatal(err)
	}
	if o := scans[f.repo]; o.Branch != "develop" || o.DefaultBranch != "main" {
		t.Errorf("named default: %+v, want develop and main", o)
	} else if len(o.Capabilities) != 1 || o.Capabilities[0] != cirun.CapabilitySAST {
		t.Errorf("capabilities %v, want sast only", o.Capabilities)
	}
	if o := scans[f.noDefaultRepo]; o.Branch != "master" || o.DefaultBranch != "" {
		t.Errorf("no default known: %+v, want master and none", o)
	}
	verdicts, err := repo.LastBranchVerdicts(ctx, f.tenant, []shared.ID{unknown})
	if err != nil {
		t.Fatal(err)
	}
	if v := verdicts[unknown]; v.Gate() != cirun.GateFailing || v.Branch != "master" || v.Request {
		t.Errorf("last result: %+v, want failing on master", v)
	}
	run(f.noDefaultRepo, unknown, "merge_request_event", "fix/a", "fail", false)
	if verdicts, err = repo.LastBranchVerdicts(ctx, f.tenant, []shared.ID{unknown}); err != nil || !verdicts[unknown].Request {
		t.Errorf("a merge request's result: %+v %v, want it marked", verdicts[unknown], err)
	}
	if scans, err = repo.OtherBranchScans(ctx, f.tenant, ids); err != nil || scans[f.noDefaultRepo].Branch != "master" {
		t.Errorf("a merge request is no branch scan: %+v %v", scans[f.noDefaultRepo], err)
	}
	// Another organization that names the ids reads nothing.
	other := shared.NewID()
	if scans, err = repo.OtherBranchScans(ctx, other, ids); err != nil || len(scans) != 0 {
		t.Errorf("another organization read %d scans, %v", len(scans), err)
	}
	if verdicts, err = repo.LastBranchVerdicts(ctx, other, []shared.ID{unknown}); err != nil || len(verdicts) != 0 {
		t.Errorf("another organization read %d results, %v", len(verdicts), err)
	}
}
