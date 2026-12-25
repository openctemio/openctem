package cirun

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type fakePipelineRepo struct {
	cirun.Repository
	pipelines []cirun.Pipeline
	last      map[shared.ID]cirun.BranchVerdict
}

func (f *fakePipelineRepo) ListPipelines(context.Context, shared.ID, cirun.PipelineFilter) ([]cirun.Pipeline, error) {
	return f.pipelines, nil
}

func (f *fakePipelineRepo) LastBranchVerdicts(_ context.Context, _ shared.ID, ids []shared.ID) (map[shared.ID]cirun.BranchVerdict, error) {
	out := map[shared.ID]cirun.BranchVerdict{}
	for _, id := range ids {
		if v, ok := f.last[id]; ok {
			out[id] = v
		}
	}
	return out, nil
}

// The count covers every page: it stands above rows that say "Failing on
// master" while the default branch has no result.
func TestListPipelines_CountsFailingElsewhere(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	ran, retired := now.Add(-time.Hour), now.Add(-time.Minute)
	f := &fakePipelineRepo{last: map[shared.ID]cirun.BranchVerdict{}}
	add := func(name, onDefault, elsewhere string, retiredAt *time.Time) {
		p := cirun.Pipeline{ID: shared.NewID(), RepositoryName: name, LastRunAt: &ran, LastDefaultVerdict: onDefault, RetiredAt: retiredAt}
		f.pipelines = append(f.pipelines, p)
		if elsewhere != "" {
			f.last[p.ID] = cirun.BranchVerdict{Verdict: elsewhere, Branch: "master", At: ran}
		}
	}
	add("acme/a", "", cirun.VerdictFail, nil)
	add("acme/b", "", cirun.VerdictFail, nil)
	add("acme/c", "", cirun.VerdictPass, nil)
	add("acme/d", cirun.VerdictPass, cirun.VerdictFail, nil) // its own result counts
	add("acme/e", "", cirun.VerdictFail, &retired)           // hidden
	add("shop/f", "", cirun.VerdictFail, nil)
	svc := &Service{repo: f, now: func() time.Time { return now }}

	for _, c := range []struct {
		in   PipelineListInput
		want int
	}{
		{PipelineListInput{PerPage: 1}, 3},
		{PipelineListInput{PerPage: 1, Search: "acme"}, 2},
		// The status filter narrows the rows, not the figures.
		{PipelineListInput{Statuses: []cirun.PipelineStatus{cirun.PipelineFailing}}, 3},
	} {
		out, err := svc.ListPipelines(context.Background(), shared.NewID(), c.in)
		if err != nil {
			t.Fatal(err)
		}
		if out.FailingElsewhere != c.want {
			t.Errorf("%+v: failing elsewhere = %d, want %d", c.in, out.FailingElsewhere, c.want)
		}
		if len(out.Items) > 0 && out.Items[0].LastVerdict == nil {
			t.Errorf("%+v: the row lost its result of another branch", c.in)
		}
	}
}
