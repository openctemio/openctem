package postgres

import (
	"context"
	"fmt"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func TestFlowsForFindings_OneQuery_DB(t *testing.T) {
	db := openGroupsDB(t)
	ctx := context.Background()
	counted, queries := openCountedDB(t)
	seed := func(n int) (shared.ID, []shared.ID) {
		tenant := seedTestTenant(ctx, t, db)
		asset := seedTestAsset(ctx, t, db, tenant)
		findings := make([]*vulnerability.Finding, n)
		ids := make([]shared.ID, n)
		traces := make([]vulnerability.FindingTrace, n)
		for i := range n {
			f, err := vulnerability.NewFinding(tenant, asset, vulnerability.FindingSourceSAST, "tool", vulnerability.SeverityHigh, "m")
			if err != nil {
				t.Fatal(err)
			}
			f.SetFingerprint(fmt.Sprintf("flow-%s-%d", tenant, i))
			findings[i], ids[i] = f, f.ID()
			trace, ok := vulnerability.NewFindingTrace(f.Fingerprint(), "", []vulnerability.DataFlow{{Steps: []vulnerability.DataFlowStep{
				{Index: 0, LocationType: vulnerability.LocationTypeSource, Location: &vulnerability.FindingLocation{Path: "a.py", StartLine: 1, Snippet: "a"}},
				{Index: 1, LocationType: vulnerability.LocationTypeSink, Location: &vulnerability.FindingLocation{Path: "b.py", StartLine: 2, Snippet: "b"}},
			}}})
			if !ok {
				t.Fatal("no trace")
			}
			traces[i] = trace
		}
		if err := NewFindingRepository(&DB{DB: db}).CreateBatch(ctx, findings); err != nil {
			t.Fatal(err)
		}
		if n, err := NewDataFlowRepository(&DB{DB: db}).ReplaceDataFlows(ctx, tenant, traces); err != nil || n != len(traces) {
			t.Fatal(n, err)
		}
		return tenant, ids
	}
	mine, ids := seed(50)
	_, others := seed(2)

	queries.reset()
	repo := NewDataFlowRepository(&DB{DB: counted})
	// The ids of another organization are asked for too: nothing of them comes.
	flows, steps, err := repo.GetDataFlowsForFindings(ctx, mine, append(append([]shared.ID{}, ids...), others...))
	if err != nil {
		t.Fatal(err)
	}
	if got := queries.count("finding_"); got != 2 {
		t.Errorf("%d queries for %d findings", got, len(ids))
	}
	if len(flows) != 50 || len(steps) != 50 {
		t.Fatalf("%d flows, %d with steps", len(flows), len(steps))
	}
	own := map[shared.ID]bool{}
	for _, id := range ids {
		own[id] = true
	}
	for _, fl := range flows {
		if !own[fl.FindingID()] || len(steps[fl.ID().String()]) != 2 {
			t.Errorf("flow of %s with %d steps", fl.FindingID(), len(steps[fl.ID().String()]))
		}
	}
	// One finding, as before.
	one, _, err := repo.GetDataFlowsWithLocations(ctx, mine, ids[0])
	if err != nil || len(one) != 1 {
		t.Fatal(len(one), err)
	}
	if other, _, err := repo.GetDataFlowsWithLocations(ctx, mine, others[0]); err != nil || len(other) != 0 {
		t.Fatal(len(other), err)
	}
}
