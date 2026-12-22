package scope

import (
	"context"
	"fmt"
	"testing"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// pagedTargetRepo serves List page by page, as the database does, and
// refuses another tenant's filter.
type pagedTargetRepo struct {
	scopedom.TargetRepository
	tenant string
	all    []*scopedom.Target
	calls  int
}

func (f *pagedTargetRepo) List(_ context.Context, filter scopedom.TargetFilter, p pagination.Pagination) (pagination.Result[*scopedom.Target], error) {
	f.calls++
	if filter.TenantID == nil || *filter.TenantID != f.tenant {
		return pagination.Result[*scopedom.Target]{}, fmt.Errorf("unscoped list")
	}
	from := min(p.Offset(), len(f.all))
	to := min(from+p.Limit(), len(f.all))
	return pagination.NewResult(f.all[from:to], int64(len(f.all)), p), nil
}

// The "why" reads every entry: a deactivated entry past the first page
// still explains a refused target (it used to read one page of 100).
func TestExplainTargets_ReadsEveryPage(t *testing.T) {
	tenant := shared.NewID()
	repo := &pagedTargetRepo{tenant: tenant.String()}
	for i := range 1250 {
		e, err := scopedom.NewTarget(tenant, scopedom.TargetTypeDomain, fmt.Sprintf("host%d.example.com", i), "", "tester")
		if err != nil {
			t.Fatal(err)
		}
		repo.all = append(repo.all, e)
	}
	repo.all[1240].Deactivate()

	svc := NewService(repo, nil, nil, logger.NewNop())
	got, err := svc.explainTargets(context.Background(), tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1250 {
		t.Fatalf("read %d entries, want 1250", len(got))
	}
	e := &Explainer{targets: got}
	code, rule := e.Uncovered("host1240.example.com")
	if code != scopedom.RefusalEntryInactive || rule == nil || rule.Pattern != "host1240.example.com" {
		t.Fatalf("Uncovered = %q %+v, want entry_inactive for the entry past the first pages", code, rule)
	}
}

// Another tenant's entries are never read: the list is always filtered by
// the caller's tenant.
func TestExplainTargets_TenantScoped(t *testing.T) {
	repo := &pagedTargetRepo{tenant: shared.NewID().String()}
	svc := NewService(repo, nil, nil, logger.NewNop())
	if _, err := svc.explainTargets(context.Background(), shared.NewID().String()); err == nil {
		t.Fatal("a list for another tenant must not succeed in this fake")
	}
}
