package ingest

import (
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// twinStateRepo answers StoredFindingStates from a fixed map; every other
// repository method is unused here.
type twinStateRepo struct {
	vulnerability.FindingRepository
	states map[string]vulnerability.StoredKeyState
	err    error
	calls  int
}

func (r *twinStateRepo) StoredFindingStates(_ context.Context, _ shared.ID, fps []string) (map[string]vulnerability.StoredKeyState, error) {
	r.calls++
	if r.err != nil {
		return nil, r.err
	}
	out := map[string]vulnerability.StoredKeyState{}
	for _, fp := range fps {
		if s, ok := r.states[fp]; ok {
			out[fp] = s
		}
	}
	return out, nil
}

type twinItem struct {
	asset shared.ID
	f     ctis.Finding
	key   *vulnerability.IdentityKey
}

func twinItems(t *testing.T, asset shared.ID, lines ...int) []twinItem {
	t.Helper()
	fs := make([]ctis.Finding, len(lines))
	for i, l := range lines {
		fs[i] = ctis.Finding{Type: ctis.FindingTypeVulnerability, RuleID: "py.cmdi",
			Location: &ctis.FindingLocation{Path: "app/run.py", StartLine: l, Snippet: "os.system(cmd)"}}
	}
	occ := sastOccurrences(fs, func(int) shared.ID { return asset })
	items := make([]twinItem, len(fs))
	for i := range fs {
		k, ok := identityV2(asset, &fs[i], "", occ[i])
		if !ok {
			t.Fatal("no SAST key")
		}
		items[i] = twinItem{asset: asset, f: fs[i], key: &k}
	}
	return items
}

func storedCopy(t *testing.T, asset shared.ID, ordinal int, s vulnerability.StoredKeyState) (string, vulnerability.StoredKeyState) {
	t.Helper()
	it := twinItems(t, asset, 1)[0]
	return it.key.WithField("occurrence", strconv.Itoa(ordinal)).Fingerprint(), s
}

func runTwinGuard(t *testing.T, repo *twinStateRepo, coverage ctis.CoverageType, items []twinItem) []int {
	t.Helper()
	p := NewFindingProcessor(repo, nil, nil, logger.NewNop())
	_, err := guardSASTTwinsOf(context.Background(), p, shared.NewID(), coverage, items,
		func(it *twinItem) (shared.ID, *ctis.Finding, *vulnerability.IdentityKey) {
			return it.asset, &it.f, it.key
		},
		func(it *twinItem, k vulnerability.IdentityKey, _ []string) { it.key = &k })
	if err != nil {
		t.Fatal(err)
	}
	out := make([]int, len(items))
	for i, it := range items {
		out[i], _ = strconv.Atoi(it.key.Field("occurrence"))
	}
	return out
}

func TestGuardSASTTwins(t *testing.T) {
	asset := shared.NewID()
	onMain := vulnerability.StoredKeyState{}
	prOnly := vulnerability.StoredKeyState{BranchOnly: true}
	fixed := vulnerability.StoredKeyState{Resolved: true}
	states := func(pairs ...any) map[string]vulnerability.StoredKeyState {
		m := map[string]vulnerability.StoredKeyState{}
		for i := 0; i+1 < len(pairs); i += 2 {
			fp, s := storedCopy(t, asset, pairs[i].(int), pairs[i+1].(vulnerability.StoredKeyState))
			m[fp] = s
		}
		return m
	}
	cases := []struct {
		name     string
		coverage ctis.CoverageType
		stored   map[string]vulnerability.StoredKeyState
		lines    []int
		want     []int
	}{
		{"incremental new copy of a copy on the default branch", ctis.CoverageIncremental, states(0, onMain), []int{40}, []int{1}},
		{"incremental re-sighting of a pull request's own copy", ctis.CoverageIncremental, states(0, prOnly), []int{40}, []int{0}},
		{"incremental hit on a fixed copy keeps the natural key", ctis.CoverageIncremental, states(0, fixed), []int{40}, []int{0}},
		{"partial scan sees fewer copies than are stored", ctis.CoveragePartial, states(0, onMain, 1, onMain), []int{30}, []int{2}},
		{"unknown coverage sees fewer live copies than are stored", "", states(0, onMain, 1, onMain, 2, onMain, 3, fixed), []int{30, 50}, []int{4, 5}},
		{"a copy only a pull request has seen is not a live one", ctis.CoveragePartial, states(0, onMain, 1, onMain, 2, prOnly), []int{30, 50}, []int{0, 1}},
		{"a fixed copy is not a live one", ctis.CoveragePartial, states(0, onMain, 1, onMain, 2, fixed), []int{30, 50}, []int{0, 1}},
		{"partial scan sees every copy", ctis.CoveragePartial, states(0, onMain, 1, onMain), []int{5, 15}, []int{0, 1}},
		{"full scan is never guarded", ctis.CoverageFull, states(0, onMain, 1, onMain), []int{30}, []int{0}},
		{"nothing stored", ctis.CoverageIncremental, states(), []int{1, 2}, []int{0, 1}},
		{"copies stored past one probe block", ctis.CoveragePartial, func() map[string]vulnerability.StoredKeyState {
			m := map[string]vulnerability.StoredKeyState{}
			for o := 0; o < 40; o++ {
				fp, s := storedCopy(t, asset, o, onMain)
				m[fp] = s
			}
			return m
		}(), []int{9}, []int{40}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := runTwinGuard(t, &twinStateRepo{states: tc.stored}, tc.coverage, twinItems(t, asset, tc.lines...))
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("occurrences = %v, want %v", got, tc.want)
				}
			}
		})
	}
}

func TestGuardSASTTwins_LookupFailureIsAnError(t *testing.T) {
	asset, down := shared.NewID(), errors.New("db down")
	p := NewFindingProcessor(&twinStateRepo{err: down}, nil, nil, logger.NewNop())
	_, err := guardSASTTwinsOf(context.Background(), p, shared.NewID(), ctis.CoverageIncremental, twinItems(t, asset, 4, 8),
		func(it *twinItem) (shared.ID, *ctis.Finding, *vulnerability.IdentityKey) {
			return it.asset, &it.f, it.key
		},
		func(*twinItem, vulnerability.IdentityKey, []string) { t.Error("a key was changed") })
	if !errors.Is(err, down) {
		t.Errorf("err = %v, want the lookup's", err)
	}
}

func TestTwinGuardCoverage_FullOnlyOnTheDefaultBranch(t *testing.T) {
	r := &ctis.Report{Metadata: ctis.ReportMetadata{CoverageType: ctis.CoverageFull,
		Branch: &ctis.BranchInfo{Name: "feature/x"}}}
	if c := twinGuardCoverage(r); c != ctis.CoveragePartial {
		t.Fatalf("a full claim on a feature branch = %q, want partial", c)
	}
	r.Metadata.Branch.IsDefaultBranch = true
	if c := twinGuardCoverage(r); c != ctis.CoverageFull {
		t.Fatalf("full on the default branch = %q", c)
	}
}
