package cirun

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// refusalRepo records what a judged run was told about closing.
type refusalRepo struct {
	gapRepo
	run    *cirun.Run
	getErr error
	stored []string
}

func (r *refusalRepo) GetRun(context.Context, shared.ID, shared.ID) (*cirun.Run, error) {
	return r.run, r.getErr
}

func (r *refusalRepo) SetCloseRefusal(_ context.Context, tenantID, runID shared.ID, reason string) error {
	if tenantID != r.run.TenantID || runID != r.run.ID {
		return errors.New("another run")
	}
	r.stored = append(r.stored, reason)
	return nil
}

type coverageIngester struct {
	ReportIngester
	calls int
}

func (c *coverageIngester) EvaluateCIRunCoverage(context.Context, ingest.CIRunCoverage) ingest.CoverageOutcome {
	c.calls++
	return ingest.CoverageOutcome{}
}

type namedDefaults struct {
	branchesByName
	names []string
}

func (n namedDefaults) DefaultBranchNames(context.Context, shared.ID) ([]string, error) {
	return n.names, nil
}

// Every reason a judged run closes nothing is stored on the run, so it can be
// shown to the people who see the run.
func TestCIRun_CloseRefusalIsShown(t *testing.T) {
	repoID, pipeline, trust := shared.NewID(), shared.NewID(), shared.NewID()
	mk := func(name string, def bool) *branch.Branch {
		b, err := branch.NewBranch(repoID, name, branch.TypeOther)
		if err != nil {
			t.Fatal(err)
		}
		b.SetDefault(def)
		return b
	}
	store := branchesByName{byName: map[string]*branch.Branch{"main": mk("main", true), "release/2.x": mk("release/2.x", false)}}

	type setup struct {
		run  *cirun.Run
		in   runCloseInput
		repo *refusalRepo
		svc  *Service
	}
	cases := []struct {
		name string
		edit func(*setup)
		want string
	}{
		{"eligible", func(*setup) {}, ""},
		{"not verified", func(s *setup) { s.run.TrustConfigID = nil }, "not_verified"},
		{"not a push", func(s *setup) { s.run.PullRequest = "7" }, "not_a_push"},
		{"no pipeline", func(s *setup) { s.run.PipelineID = nil }, "no_pipeline"},
		{"branch not counting", func(s *setup) { s.run.Branch = "release/2.x" }, "branch_not_counting"},
		{"scan failures", func(s *setup) { s.in.scanFailures = 1 }, "scan_failures"},
		{"uploads not applied", func(s *setup) { s.in.uploadsNotApplied = 1 }, "uploads_not_applied"},
		{"findings over cap", func(s *setup) { s.in.overCap = true }, "findings_over_cap"},
		{"no reports", func(s *setup) { s.run.ReportsCount = 0 }, "no_reports"},
		{"coverage gap", func(s *setup) { s.repo.gaps = 1 }, "coverage_gap"},
		{"lookup failed", func(s *setup) { s.repo.err = errors.New("db down") }, "lookup_failed"},
		{"run not readable", func(s *setup) { s.repo.getErr = errors.New("db down") }, "lookup_failed"},
		{"no one default branch", func(s *setup) {
			s.svc.branches = namedDefaults{branchesByName: store, names: []string{"main", "master"}}
		}, "no_one_default_branch"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			run := &cirun.Run{TenantID: shared.NewID(), ID: shared.NewID(), RepositoryAssetID: repoID, TrustConfigID: &trust,
				Issuer: cirun.GitHubIssuer, Branch: "main", Event: "push", PipelineID: &pipeline, ReportsCount: 1,
				Tools: []cirun.ToolLabel{{Name: "semgrep"}}}
			repo := &refusalRepo{run: run}
			ing := &coverageIngester{}
			s := &setup{run: run, repo: repo, svc: &Service{branches: store, repo: repo, ingester: ing, log: logger.NewNop()}}
			tc.edit(s)

			s.svc.closeCoveredFindings(context.Background(), run, s.in)

			if len(repo.stored) != 1 || repo.stored[0] != tc.want {
				t.Fatalf("stored = %q, want [%q]", repo.stored, tc.want)
			}
			if closed := ing.calls == 1; closed != (tc.want == "") {
				t.Fatalf("closing ran = %v with reason %q", closed, tc.want)
			}
		})
	}
}
