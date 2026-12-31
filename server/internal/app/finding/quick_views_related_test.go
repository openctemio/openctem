package finding

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

type facetCall struct {
	sql   string
	args  []any
	preds []string
}

// facetRecorder keeps what each count statement was asked for. It answers
// each column with the statement's number times 100 plus the column.
type facetRecorder struct {
	vulnerability.FindingRepository
	calls []facetCall
	// large names the relations whose findings are more than a few.
	large  map[string]bool
	probes []string
}

func (r *facetRecorder) RelatedFindingsExceed(_ context.Context, relation, _, _ string, n int) (bool, error) {
	r.probes = append(r.probes, relation+" "+strconv.Itoa(n))
	return r.large[relation], nil
}

func (r *facetRecorder) CountFacetsWhere(_ context.Context, w *filterspec.Where, preds []string) ([]int64, error) {
	r.calls = append(r.calls, facetCall{w.SQL, w.Args, preds})
	out := make([]int64, len(preds))
	for i := range out {
		out[i] = int64(len(r.calls)*100 + i)
	}
	return out, nil
}

func (r *facetRecorder) CountFacetsWhereCapped(ctx context.Context, w *filterspec.Where, preds []string) ([]int64, error) {
	return r.CountFacetsWhere(ctx, w, preds)
}

// The views about the caller's own or team's findings are counted from the
// ids of those findings, each set in a statement of its own, so their cost
// follows what the caller has and not what the organization has. The other
// views are not narrowed.
func TestQuickViewsAboutMeReadByID(t *testing.T) {
	repo := &facetRecorder{}
	svc := &VulnerabilityService{findingRepo: repo}
	caller := FilterCaller{TenantID: shared.NewID().String(), UserID: shared.NewID().String(), IsAdmin: true}
	out, err := svc.CountQuickViewsIn(context.Background(), caller, false, "", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	const byID = "AND findings.id = ANY(ARRAY("
	tenantFirst := vulnerability.FindingFields.TenantSQL + " = $"
	var narrowed, plain int
	for _, c := range repo.calls {
		about := 0
		for _, p := range c.preds {
			if strings.Contains(p, "findings.assigned_to") {
				about++
			}
		}
		// The repository refuses a filter that does not start with the tenant.
		if !strings.HasPrefix(c.sql, tenantFirst) {
			t.Errorf("statement does not start with the tenant: %.60s", c.sql)
		}
		switch {
		case strings.Contains(c.sql, byID):
			narrowed++
			if about != len(c.preds) {
				t.Errorf("a statement narrowed to the caller counts another view: %v", c.preds)
			}
		default:
			plain++
			if about != 0 {
				t.Errorf("a view about the caller is counted over every finding: %v", c.preds)
			}
		}
		// Every placeholder has its value and every value its placeholder.
		all := c.sql + strings.Join(c.preds, " ")
		for i := range c.args {
			if !strings.Contains(all, "$"+strconv.Itoa(i+1)) {
				t.Errorf("argument %d is not used", i+1)
			}
		}
		if strings.Contains(all, "$"+strconv.Itoa(len(c.args)+1)) {
			t.Errorf("placeholder %d has no argument", len(c.args)+1)
		}
	}
	if narrowed != 2 || plain != 1 {
		t.Fatalf("statements: %d narrowed, %d over every finding; want 2 (me, my team) and 1", narrowed, plain)
	}
	// Each view gets the number of its own column.
	if len(out) != len(vulnerability.FindingQuickViews(false)) {
		t.Fatalf("got %d views", len(out))
	}
	seen := map[int64]string{}
	for _, v := range out {
		if v.Count < 100 {
			t.Errorf("view %s has no count", v.Key)
		}
		if other, dup := seen[v.Count]; dup {
			t.Errorf("views %s and %s share a column", v.Key, other)
		}
		seen[v.Count] = v.Key
	}

	// Only the views asked for are counted: none about the caller, one
	// statement.
	repo.calls = nil
	if _, err = svc.CountQuickViewsIn(context.Background(), caller, false, "", []string{"waiting_fix"}, true); err != nil {
		t.Fatal(err)
	}
	if len(repo.calls) != 1 || strings.Contains(repo.calls[0].sql, byID) {
		t.Fatalf("waiting_fix alone: %d statements", len(repo.calls))
	}
}

// Reading by id pays for every id in every count. A person with more findings
// than a count shows is counted like everyone else, where each count stops
// after the first matches.
func TestQuickViewsALargeSetIsNotReadByID(t *testing.T) {
	repo := &facetRecorder{large: map[string]bool{"me": true}}
	svc := &VulnerabilityService{findingRepo: repo}
	caller := FilterCaller{TenantID: shared.NewID().String(), UserID: shared.NewID().String(), IsAdmin: true}
	if _, err := svc.CountQuickViewsIn(context.Background(), caller, false, "", nil, true); err != nil {
		t.Fatal(err)
	}
	var narrowed int
	for _, c := range repo.calls {
		if strings.Contains(c.sql, "AND findings.id = ANY(ARRAY(") {
			narrowed++
		}
	}
	if narrowed != 1 {
		t.Fatalf("%d statements read by id, want 1 (my team only)", narrowed)
	}
	want := []string{"me " + strconv.Itoa(vulnerability.FindingCountCap), "my_team " + strconv.Itoa(vulnerability.FindingCountCap)}
	if !slices.Equal(repo.probes, want) {
		t.Fatalf("probes %v, want %v", repo.probes, want)
	}
}
