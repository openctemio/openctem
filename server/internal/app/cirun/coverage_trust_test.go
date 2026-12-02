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
