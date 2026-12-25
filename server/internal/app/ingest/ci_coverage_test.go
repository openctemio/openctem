package ingest

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ciCovRepo serves a CI run's candidates and records what it is asked to do.
type ciCovRepo struct {
	settleRecorder
	vulnerability.ClosureProposalRepository
	stale     []shared.ID
	open      int
	query     ingestreport.CIRunCoverageQuery
	resolved  []shared.ID
	proposals []vulnerability.ClosureProposalRecord
	sweeps    int
	// sweptSources are the sources of each branch sweep.
	sweptSources [][]string
	// newer are the sources a newer run of the branch scanned already.
	newer []string
}

func (r *ciCovRepo) AutoFixBranchOccurrencesNotInRun(_ context.Context, _, _ shared.ID, _ string, sources []string, _ shared.ID) ([]shared.ID, error) {
	r.sweptSources = append(r.sweptSources, sources)
	return []shared.ID{r.fixed}, nil
}

func (r *ciCovRepo) SourcesOfNewerRuns(context.Context, shared.ID, shared.ID, string, []string) ([]string, error) {
	return r.newer, nil
}

func (r *ciCovRepo) CIRunCoverageStaleFindings(_ context.Context, _ shared.ID, q ingestreport.CIRunCoverageQuery) ([]shared.ID, int, int, error) {
	r.query = q
	return r.stale, r.open, 0, nil
}

func (r *ciCovRepo) ResolveRepoCoverageStale(_ context.Context, _ shared.ID, ids []shared.ID) ([]shared.ID, error) {
	r.resolved = append(r.resolved, ids...)
	return ids, nil
}

func (r *ciCovRepo) RecordClosureProposals(_ context.Context, _ shared.ID, recs []vulnerability.ClosureProposalRecord) (int, error) {
	r.proposals = append(r.proposals, recs...)
	return len(recs), nil
}

func (r *ciCovRepo) CancelStaleClosureProposals(context.Context, shared.ID) (int, error) {
	r.sweeps++
	return 0, nil
}

func ciCoverageCase(t *testing.T, stale, open int, branchDefault bool) (*Service, *ciCovRepo, CIRunCoverage) {
	t.Helper()
	repo := &ciCovRepo{settleRecorder: settleRecorder{fixed: shared.NewID()}, open: open}
	for range stale {
		repo.stale = append(repo.stale, shared.NewID())
	}
	svc := &Service{logger: logger.NewNop(), findingRepo: repo, coverageGuard: DefaultBlindingGuard(),
		closureSettings: fixedClosure{Mode: tenant.ClosingModeAuto}}
	br := testBranch(t, "main", true, false)
	if !branchDefault {
		br = testBranch(t, "release/1.x", false, true)
	}
	return svc, repo, CIRunCoverage{TenantID: shared.NewID(), RunID: shared.NewID(), PipelineID: shared.NewID(),
		RepositoryID: shared.NewID(), Branch: br, Tools: []CIRunTool{{Name: "semgrep", Sources: []string{"sast"}}}}
}

// A clean default-branch CI run closes what its pipeline last saw and it no
// longer reports, asking with its tool and pipeline.
func TestEvaluateCIRunCoverage_DefaultBranchCloses(t *testing.T) {
	svc, repo, in := ciCoverageCase(t, 3, 10, true)
	out := svc.EvaluateCIRunCoverage(context.Background(), in)
	if len(out.Resolved) != 3 || out.Held || len(repo.settled) != 0 {
		t.Fatalf("outcome = %+v settled = %v", out, repo.settled)
	}
	if repo.sweeps != 1 {
		t.Fatalf("proposals no longer true were swept %d times, want once per run", repo.sweeps)
	}
	if repo.query.PipelineID != in.PipelineID || repo.query.ToolName != "semgrep" || repo.query.RunID != in.RunID {
		t.Fatalf("query = %+v", repo.query)
	}
}

// The mass-close breaker holds a run that would close most of the open
// findings: nothing closes, every candidate goes to a person.
func TestEvaluateCIRunCoverage_BreakerHoldsMassClose(t *testing.T) {
	svc, repo, in := ciCoverageCase(t, 150, 160, true)
	out := svc.EvaluateCIRunCoverage(context.Background(), in)
	if !out.Held || len(repo.resolved) != 0 || len(out.Resolved) != 0 {
		t.Fatalf("a mass close was not held: %+v", out)
	}
	if len(repo.proposals) != 150 || repo.proposals[0].Method != vulnerability.ClosureMethodCIDefaultBranch || repo.proposals[0].EvidenceAt.IsZero() {
		t.Fatalf("proposals = %d", len(repo.proposals))
	}
}

// On a protected branch the run marks its occurrences and settles only what
// no counting branch has open; it never runs the default-branch close.
func TestEvaluateCIRunCoverage_ProtectedBranchSettles(t *testing.T) {
	svc, repo, in := ciCoverageCase(t, 3, 10, false)
	out := svc.EvaluateCIRunCoverage(context.Background(), in)
	if len(repo.settled) != 1 || len(repo.resolved) != 0 || len(out.Resolved) != 1 {
		t.Fatalf("outcome = %+v settled = %v resolved = %v", out, repo.settled, repo.resolved)
	}
}

// A branch that does not count closes nothing.
func TestEvaluateCIRunCoverage_FeatureBranchNothing(t *testing.T) {
	svc, repo, in := ciCoverageCase(t, 3, 10, true)
	in.Branch = testBranch(t, "release/2.x", false, false)
	if out := svc.EvaluateCIRunCoverage(context.Background(), in); out.Reason != "disabled" || len(repo.resolved) != 0 {
		t.Fatalf("outcome = %+v", out)
	}
}

// A tool answers only for the sources its reports covered, and a tool with
// no recorded sources (a run judged across an upgrade) closes nothing.
func TestCIRunCoverage_ToolClosesOnlyItsSources(t *testing.T) {
	svc, repo, in := ciCoverageCase(t, 3, 50, true)
	in.Tools = []CIRunTool{{Name: "trivy", Sources: []string{"iac"}}, {Name: "legacy"}}
	out := svc.EvaluateCIRunCoverage(context.Background(), in)
	if len(repo.sweptSources) != 1 || len(repo.sweptSources[0]) != 1 || repo.sweptSources[0][0] != "iac" {
		t.Fatalf("branch sweeps %v, want one for trivy limited to iac", repo.sweptSources)
	}
	if repo.query.ToolName != "trivy" || len(repo.query.Sources) != 1 || repo.query.Sources[0] != "iac" {
		t.Fatalf("query %+v, want trivy limited to iac", repo.query)
	}
	if len(out.Resolved) != 3 {
		t.Fatalf("resolved %d", len(out.Resolved))
	}
}

// A run that a newer run of the branch followed closes nothing of what that
// one scanned.
func TestCIRunCoverage_OlderRunClosesNothing(t *testing.T) {
	svc, repo, in := ciCoverageCase(t, 1, 10, true)
	repo.newer = []string{"sast"}
	if out := svc.EvaluateCIRunCoverage(context.Background(), in); len(out.Resolved)+len(out.Proposed)+len(repo.sweptSources) != 0 {
		t.Fatalf("an older run closed something: %+v, sweeps %v", out, repo.sweptSources)
	}
	in.Tools[0].Sources = []string{"sast", "secret"}
	svc.EvaluateCIRunCoverage(context.Background(), in)
	if len(repo.sweptSources) != 1 || len(repo.sweptSources[0]) != 1 || repo.sweptSources[0][0] != "secret" {
		t.Fatalf("sources swept: %v, want only secret", repo.sweptSources)
	}
}
