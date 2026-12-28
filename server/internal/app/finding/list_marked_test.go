package finding

import (
	"bytes"
	"context"
	"reflect"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// markedRepo has one finding. marked is its answer to whether a duplicate is
// marked, asked what the facts were read with.
type markedRepo struct {
	vulnerability.FindingRepository
	page          []*vulnerability.Finding
	marked, asked bool
}

func (r *markedRepo) ListWhere(context.Context, *filterspec.Where, pagination.Pagination) (pagination.Result[*vulnerability.Finding], error) {
	panic("the list with facts asks for the mark")
}
func (r *markedRepo) CountWhere(context.Context, *filterspec.Where) (int64, error) { return 1, nil }
func (r *markedRepo) GetStatsWhere(context.Context, *filterspec.Where) (*vulnerability.FindingStats, error) {
	return nil, nil
}
func (r *markedRepo) ListWhereMarked(_ context.Context, _ *filterspec.Where, page pagination.Pagination) (pagination.Result[*vulnerability.Finding], bool, error) {
	return pagination.NewResult(r.page, 1, page), r.marked, nil
}
func (r *markedRepo) FindingPageFactsWhere(_ context.Context, _ *filterspec.Where, _ shared.ID, _ []shared.ID, marked bool) (map[shared.ID]vulnerability.FindingPageFacts, error) {
	r.asked = marked
	return nil, nil // the caller can read none of the duplicates
}

// That a duplicate is marked, when the caller can read none, reaches the read
// of the facts and nothing else: the answer is the one of a finding without
// duplicates, and the log says nothing.
func TestListWithFacts_TheMarkStaysInside(t *testing.T) {
	tenant, user := shared.NewID(), shared.NewID()
	f, err := vulnerability.NewFinding(tenant, shared.NewID(), vulnerability.FindingSourceDAST, "tool", vulnerability.SeverityHigh, "message")
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	repo := &markedRepo{page: []*vulnerability.Finding{f}}
	svc := NewVulnerabilityService(nil, repo, logger.New(logger.Config{Level: "debug", Format: "json", Output: &log}))
	svc.SetDataScope(newFullDataEnforcer(&fullDataScopeRepo{}))
	list := func(marked bool) (pagination.Result[*vulnerability.Finding], map[shared.ID]FindingRowFacts) {
		t.Helper()
		repo.marked, repo.asked = marked, !marked
		log.Reset()
		result, facts, err := svc.ListFindingsWithFactsBySpec(context.Background(), FilterCaller{TenantID: tenant.String(), UserID: user.String()}, &filterspec.Spec{})
		if err != nil {
			t.Fatal(err)
		}
		if repo.asked != marked {
			t.Errorf("marked %v: the facts were read with %v", marked, repo.asked)
		}
		if log.Len() != 0 {
			t.Errorf("marked %v: the log has %s", marked, log.String())
		}
		return result, facts
	}
	none, noneFacts := list(false)
	hidden, hiddenFacts := list(true)
	if len(noneFacts) != 1 || !reflect.DeepEqual(none, hidden) || !reflect.DeepEqual(noneFacts, hiddenFacts) {
		t.Errorf("a duplicate the caller cannot read changes the answer: %+v, without one %+v", hiddenFacts, noneFacts)
	}
}
