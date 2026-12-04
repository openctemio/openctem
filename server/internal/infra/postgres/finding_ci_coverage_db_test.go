package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A CI run closes only what it scanned: trivy answers dependencies (sca) in
// one job and infrastructure code (iac) in another, and a run that ran only
// the iac job proves nothing about the dependency findings trivy reported
// in an earlier run of the same pipeline. Tenant-scoped.
func TestCIRunCoverage_ClosesOnlyTheSourcesTheRunScanned(t *testing.T) {
	ctx := context.Background()
	f := newBranchOnlyFixture(ctx, t)
	findings := NewFindingRepository(&DB{DB: f.db})
	runs := NewCIRunRepository(&DB{DB: f.db})
	now := time.Now().UTC()

	p, _, err := runs.UpsertPipeline(ctx, &cirun.Pipeline{ID: shared.NewID(), TenantID: f.tenant, Provider: cirun.ProviderGitLab,
		Issuer: "https://gitlab.example.com", ExternalRepoID: "7", WorkflowPath: ".gitlab-ci.yml", RepositoryAssetID: f.repo,
		RepositoryName: "gitlab.example.com/acme/app", CreatedAt: now}, false, cirun.PipelineCaps{})
	if err != nil {
		t.Fatal(err)
	}
	run := func(at time.Time, status string, fps ...string) shared.ID {
		id := shared.NewID()
		var evaluated any
		if status == "evaluated" {
			evaluated = at.Add(time.Minute)
		}
		f.exec(ctx, t, `INSERT INTO ci_runs (id, tenant_id, repository_asset_id, provider, issuer, repository, branch,
				is_default_branch, status, created_at, evaluated_at, pipeline_id)
			VALUES ($1, $2, $3, 'gitlab', 'https://gitlab.example.com', 'gitlab.example.com/acme/app', 'main', TRUE, $4, $5, $6, $7)`,
			id.String(), f.tenant.String(), f.repo.String(), status, at, evaluated, p.ID.String())
		for _, fp := range fps {
			f.exec(ctx, t, `INSERT INTO ci_run_findings (tenant_id, run_id, fingerprint) VALUES ($1, $2, $3)`,
				f.tenant.String(), id.String(), fp)
		}
		return id
	}
	trivy := func(source string) (shared.ID, string) {
		id, fp := f.finding(ctx, t, f.tenant, f.repo, &f.main)
		f.exec(ctx, t, `UPDATE findings SET tool_name = 'trivy', last_seen_tool = 'trivy', source = $2,
			last_seen_at = NOW() - interval '2 days' WHERE id = $1`, id.String(), source)
		return id, fp
	}
	dep, depFP := trivy("sca")
	iac, iacFP := trivy("iac")
	// The earlier run saw both (the sca and the iac job reported into it).
	run(now.Add(-time.Hour), "evaluated", depFP, iacFP)
	// This run ran the iac job only and reported neither.
	current := run(now, "running")

	q := ingestreport.CIRunCoverageQuery{RepositoryID: f.repo, ToolName: "trivy", Sources: []string{"iac"}, RunID: current, PipelineID: p.ID}
	stale, open, _, err := findings.CIRunCoverageStaleFindings(ctx, f.tenant, q)
	if err != nil {
		t.Fatal(err)
	}
	if len(stale) != 1 || stale[0] != iac || open != 1 {
		t.Fatalf("stale %v (open %d), want only the iac finding %s; the dependency finding %s was not scanned", stale, open, iac, dep)
	}
	// Without sources nothing is selected (a tool the run cannot say it scanned).
	q.Sources = nil
	if stale, _, _, err := findings.CIRunCoverageStaleFindings(ctx, f.tenant, q); err != nil || len(stale) != 0 {
		t.Fatalf("no sources: stale %v err %v", stale, err)
	}
	// Another tenant's query sees nothing of this one.
	q.Sources = []string{"iac", "sca"}
	if stale, _, _, err := findings.CIRunCoverageStaleFindings(ctx, seedTestTenant(ctx, t, f.db), q); err != nil || len(stale) != 0 {
		t.Fatalf("other tenant: stale %v err %v", stale, err)
	}

	fixed, err := findings.AutoFixBranchOccurrencesNotInRun(ctx, f.tenant, f.main, "trivy", []string{"iac"}, current)
	if err != nil {
		t.Fatal(err)
	}
	if len(fixed) != 1 || fixed[0] != iac {
		t.Fatalf("auto-fixed %v, want only the iac occurrence", fixed)
	}
	var depStatus string
	if err := f.db.QueryRowContext(ctx, `SELECT status FROM finding_branch_occurrences WHERE finding_id = $1 AND branch_id = $2`,
		dep.String(), f.main.String()).Scan(&depStatus); err != nil {
		t.Fatal(err)
	}
	if depStatus != "open" {
		t.Fatalf("dependency occurrence %q, want open", depStatus)
	}
	if fixed, err := findings.AutoFixBranchOccurrencesNotInRun(ctx, f.tenant, f.main, "trivy", nil, current); err != nil || len(fixed) != 0 {
		t.Fatalf("no sources: fixed %v err %v", fixed, err)
	}
}
