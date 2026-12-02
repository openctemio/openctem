package cirun

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// branchesByName is a BranchStore keyed by branch name.
type branchesByName struct {
	byName map[string]*branch.Branch
	err    error
}

func (b branchesByName) GetByName(_ context.Context, _ shared.ID, name string) (*branch.Branch, error) {
	if b.err != nil {
		return nil, b.err
	}
	if br, ok := b.byName[name]; ok {
		return br, nil
	}
	return nil, shared.ErrNotFound
}

func (b branchesByName) GetDefaultBranch(context.Context, shared.ID) (*branch.Branch, error) {
	return nil, shared.ErrNotFound
}

func fullReport() *ctis.Report {
	return &ctis.Report{Metadata: ctis.ReportMetadata{CoverageType: ctis.CoverageFull}}
}

// A CI job decides what it scanned, not what its scan proves: its "full"
// claim stands only on the default branch, or on a protected branch for a
// push, never on any other branch, a pull request or a fork.
func TestScopeReportCoverageClaim(t *testing.T) {
	cases := []struct {
		name string
		run  cirun.Run
		want ctis.CoverageType
	}{
		{"default branch push", cirun.Run{Branch: "main", IsDefaultBranch: true}, ctis.CoverageFull},
		{"other branch", cirun.Run{Branch: "release/1.x"}, ctis.CoveragePartial},
		{"feature branch", cirun.Run{Branch: "feature/x"}, ctis.CoveragePartial},
		{"fork of default", cirun.Run{Branch: "main", IsDefaultBranch: true, Fork: true, Event: "pull_request_target"}, ctis.CoveragePartial},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			run := tc.run
			run.Repository = "github.com/acme/api"
			rep := fullReport()
			if err := ScopeReport(rep, &run); err != nil {
				t.Fatal(err)
			}
			if rep.Metadata.CoverageType != tc.want {
				t.Fatalf("coverage = %q, want %q", rep.Metadata.CoverageType, tc.want)
			}
		})
	}
	// A partial claim is never raised.
	rep := &ctis.Report{Metadata: ctis.ReportMetadata{CoverageType: ctis.CoveragePartial}}
	if err := ScopeReport(rep, &cirun.Run{Repository: "github.com/acme/api", Branch: "main", IsDefaultBranch: true}); err != nil {
		t.Fatal(err)
	}
	if rep.Metadata.CoverageType != ctis.CoveragePartial {
		t.Fatalf("partial raised to %q", rep.Metadata.CoverageType)
	}
}

// Only a push to a branch the repository marks protected is trusted with a
// full scan; the branch name never decides, and a failing lookup refuses.
func TestProtectedPushRun(t *testing.T) {
	repoID := shared.NewID()
	release, err := branch.NewBranch(repoID, "release/1.x", branch.TypeRelease)
	if err != nil {
		t.Fatal(err)
	}
	release.SetProtected(true)
	named, err := branch.NewBranch(repoID, "release/2.x", branch.TypeRelease) // release by name only
	if err != nil {
		t.Fatal(err)
	}
	store := branchesByName{byName: map[string]*branch.Branch{"release/1.x": release, "release/2.x": named}}
	s := &Service{branches: store}
	ctx := context.Background()
	run := func(br, pr string, fork bool) *cirun.Run {
		return &cirun.Run{RepositoryAssetID: repoID, Repository: "github.com/acme/api", Branch: br, PullRequest: pr, Fork: fork, Event: "push"}
	}
	if !s.protectedPushRun(ctx, run("release/1.x", "", false)) {
		t.Fatal("a push to a protected branch is not trusted")
	}
	if s.protectedPushRun(ctx, run("release/2.x", "", false)) {
		t.Fatal("a branch protected by its name only is trusted")
	}
	if s.protectedPushRun(ctx, run("release/1.x", "12", false)) {
		t.Fatal("a pull request run is trusted")
	}
	if s.protectedPushRun(ctx, run("release/1.x", "", true)) {
		t.Fatal("a fork run is trusted")
	}
	if s.protectedPushRun(ctx, run("feature/x", "", false)) {
		t.Fatal("an unknown branch is trusted")
	}
	if (&Service{branches: branchesByName{err: errors.New("db down")}}).protectedPushRun(ctx, run("release/1.x", "", false)) {
		t.Fatal("a failing lookup is trusted")
	}
}

// gapRepo is a run repository that answers the coverage gap count.
type gapRepo struct {
	cirun.Repository
	gaps int
	err  error
}

func (g gapRepo) RunCoverageGaps(context.Context, shared.ID, shared.ID) (int, error) {
	return g.gaps, g.err
}

// A judged run closes findings only when it is verified, a clean push of the
// default or a protected branch, and every report was a trusted full scan.
func TestCICloseDecision(t *testing.T) {
	repoID, pipeline, trust := shared.NewID(), shared.NewID(), shared.NewID()
	mk := func(name string, def, prot bool) *branch.Branch {
		b, err := branch.NewBranch(repoID, name, branch.TypeOther)
		if err != nil {
			t.Fatal(err)
		}
		b.SetDefault(def)
		b.SetProtected(prot)
		return b
	}
	store := branchesByName{byName: map[string]*branch.Branch{
		"main": mk("main", true, false), "release/1.x": mk("release/1.x", false, true), "release/2.x": mk("release/2.x", false, false),
	}}
	clean := func() *cirun.Run {
		return &cirun.Run{TenantID: shared.NewID(), ID: shared.NewID(), RepositoryAssetID: repoID, TrustConfigID: &trust,
			Issuer: cirun.GitHubIssuer, Branch: "main", Event: "push", PipelineID: &pipeline, ReportsCount: 1,
			Tools: []cirun.ToolLabel{{Name: "semgrep"}}}
	}
	s := &Service{branches: store, repo: gapRepo{}}
	ctx := context.Background()
	if br, why := s.ciCloseDecision(ctx, clean(), runCloseInput{}); why != ciCloseEligible || !br.IsDefault() {
		t.Fatalf("a clean default-branch push: %s", why)
	}
	prot := clean()
	prot.Branch = "release/1.x"
	if br, why := s.ciCloseDecision(ctx, prot, runCloseInput{}); why != ciCloseEligible || !br.IsProtected() {
		t.Fatalf("a clean protected-branch push: %s", why)
	}
	cases := map[string]struct {
		edit func(r *cirun.Run, in *runCloseInput, s *Service)
		want string
	}{
		"unverified":          {func(r *cirun.Run, _ *runCloseInput, _ *Service) { r.TrustConfigID = nil }, ciCloseNotVerified},
		"pull request (diff)": {func(r *cirun.Run, _ *runCloseInput, _ *Service) { r.PullRequest = "7" }, ciCloseNotPush},
		"fork":                {func(r *cirun.Run, _ *runCloseInput, _ *Service) { r.Fork = true }, ciCloseNotPush},
		"no pipeline":         {func(r *cirun.Run, _ *runCloseInput, _ *Service) { r.PipelineID = nil }, ciCloseNoPipeline},
		"named release only":  {func(r *cirun.Run, _ *runCloseInput, _ *Service) { r.Branch = "release/2.x" }, ciCloseBranch},
		"scanner failed":      {func(_ *cirun.Run, in *runCloseInput, _ *Service) { in.scanFailures = 1 }, ciCloseScanFailures},
		"capability failed":   {func(_ *cirun.Run, in *runCloseInput, _ *Service) { in.failedCaps = 1 }, ciCloseScanFailures},
		"upload not applied":  {func(_ *cirun.Run, in *runCloseInput, _ *Service) { in.uploadsNotApplied = 1 }, ciCloseUploads},
		"over cap":            {func(_ *cirun.Run, in *runCloseInput, _ *Service) { in.overCap = true }, ciCloseOverCap},
		"no reports":          {func(r *cirun.Run, _ *runCloseInput, _ *Service) { r.ReportsCount = 0 }, ciCloseNoReports},
		"partial report":      {func(_ *cirun.Run, _ *runCloseInput, s *Service) { s.repo = gapRepo{gaps: 1} }, ciCloseCoverageGap},
		"gap lookup fails":    {func(_ *cirun.Run, _ *runCloseInput, s *Service) { s.repo = gapRepo{err: errors.New("db down")} }, ciCloseLookupFailure},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			run, in, svc := clean(), runCloseInput{}, &Service{branches: store, repo: gapRepo{}}
			tc.edit(run, &in, svc)
			if _, why := svc.ciCloseDecision(ctx, run, in); why != tc.want {
				t.Fatalf("reason = %s, want %s", why, tc.want)
			}
		})
	}
}
