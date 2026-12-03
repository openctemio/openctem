package ingest

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// settleRecorder is a finding repository whose protected-branch sweep marks
// one finding fixed and records what it is asked to settle.
type settleRecorder struct {
	stubFindingRepository
	fixed   shared.ID
	plain   int
	settled [][]shared.ID
}

func (r *settleRecorder) AutoResolveStaleBranchOccurrences(context.Context, shared.ID, shared.ID, string, string) (int64, error) {
	r.plain++
	return 1, nil
}

func (r *settleRecorder) AutoFixStaleBranchOccurrences(context.Context, shared.ID, shared.ID, string, string) ([]shared.ID, error) {
	return []shared.ID{r.fixed}, nil
}

func (r *settleRecorder) ResolveFixedOnEveryCountingBranch(_ context.Context, _, _ shared.ID, ids []shared.ID) ([]shared.ID, error) {
	r.settled = append(r.settled, ids)
	return ids, nil
}

func (r *settleRecorder) FindingRiskTiers(_ context.Context, _ shared.ID, ids []shared.ID) (map[shared.ID]vulnerability.RiskTier, error) {
	out := make(map[shared.ID]vulnerability.RiskTier, len(ids))
	for _, id := range ids {
		out[id] = vulnerability.RiskTierStandard
	}
	return out, nil
}

func testBranch(t *testing.T, name string, isDefault, protected bool) *branch.Branch {
	t.Helper()
	b, err := branch.NewBranch(shared.NewID(), name, branch.TypeOther)
	if err != nil {
		t.Fatal(err)
	}
	b.SetDefault(isDefault)
	b.SetProtected(protected)
	return b
}

// Only a trusted run (settle) on a protected branch that is not the default
// settles canonical findings; every other sweep marks occurrences only.
func TestSweepBranchOccurrences_SettlesOnlyProtected(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		br     *branch.Branch
		settle bool
		want   bool
	}{
		{"protected, trusted run", testBranch(t, "release/1.x", false, true), true, true},
		{"protected, untrusted run", testBranch(t, "release/1.x", false, true), false, false},
		{"named release, not protected", testBranch(t, "release/2.x", false, false), true, false},
		{"default branch", testBranch(t, "main", true, true), true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := &settleRecorder{fixed: shared.NewID()}
			svc := &Service{logger: logger.NewNop(), findingRepo: repo, closureSettings: fixedClosure{Mode: tenant.ClosingModeAuto}}
			n, err := svc.sweepBranchOccurrences(ctx, shared.NewID(), tc.br, "semgrep", "report-1", tc.settle)
			if err != nil || n != 1 {
				t.Fatalf("sweep = %d, %v", n, err)
			}
			if got := len(repo.settled) == 1; got != tc.want {
				t.Fatalf("settled = %v, want %v", repo.settled, tc.want)
			}
			if !tc.want && repo.plain != 1 {
				t.Fatalf("plain sweep calls = %d, want 1", repo.plain)
			}
		})
	}
}

// The organization's closing mode still decides: in review, a protected
// branch's fix proposes nothing and closes nothing (the next default-branch
// evaluation proposes it).
func TestSweepBranchOccurrences_ReviewModeClosesNothing(t *testing.T) {
	repo := &settleRecorder{fixed: shared.NewID()}
	svc := &Service{logger: logger.NewNop(), findingRepo: repo, closureSettings: fixedClosure{Mode: tenant.ClosingModeReview}}
	if _, err := svc.sweepBranchOccurrences(context.Background(), shared.NewID(), testBranch(t, "release/1.x", false, true), "semgrep", "r", true); err != nil {
		t.Fatal(err)
	}
	if len(repo.settled) != 0 {
		t.Fatalf("review mode settled %v", repo.settled)
	}
}
