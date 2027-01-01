package finding

import (
	"bytes"
	"context"
	"reflect"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/datascope"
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
	plain         int // lists read without asking for the mark
}

func (r *markedRepo) ListWhere(_ context.Context, _ *filterspec.Where, page pagination.Pagination) (pagination.Result[*vulnerability.Finding], error) {
	r.plain++
	return pagination.NewResult(r.page, 1, page), nil
}
func (r *markedRepo) CountWhere(context.Context, *filterspec.Where) (int64, error) { return 1, nil }
func (r *markedRepo) GetStatsWhere(context.Context, *filterspec.Where) (*vulnerability.FindingStats, error) {
	return nil, nil
}
func (r *markedRepo) ListWhereCapped(_ context.Context, _ *filterspec.Where, page pagination.Pagination) (pagination.Result[*vulnerability.Finding], bool, error) {
	r.plain++
	return pagination.NewResult(r.page, 1, page), false, nil
}
func (r *markedRepo) ListWhereNoted(_ context.Context, _ *filterspec.Where, page pagination.Pagination, _, marked bool) (pagination.Result[*vulnerability.Finding], bool, vulnerability.FindingListNotes, error) {
	if !marked {
		r.plain++
	}
	return pagination.NewResult(r.page, 1, page), false, vulnerability.FindingListNotes{Marked: marked && r.marked}, nil
}
func (r *markedRepo) FindingPageFactsWhere(_ context.Context, _ *filterspec.Where, _ shared.ID, _ []shared.ID, marked bool) (map[shared.ID]vulnerability.FindingPageFacts, error) {
	r.asked = marked
	return nil, nil // the caller can read none of the duplicates
}

// For a caller with all data, that a duplicate is marked, when they can read
// none, reaches the read of the facts and nothing else: the answer is the one
// of a finding without duplicates, and the log says nothing.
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
	list := func(marked bool) (FindingListPage, map[shared.ID]FindingRowFacts) {
		t.Helper()
		repo.marked, repo.asked = marked, !marked
		log.Reset()
		result, facts, err := svc.ListFindingsWithFactsBySpec(context.Background(), FilterCaller{TenantID: tenant.String(), UserID: user.String()}, &filterspec.Spec{}, false)
		if err != nil {
			t.Fatal(err)
		}
		if repo.asked != marked {
			t.Errorf("marked %v: the facts were read with %v", marked, repo.asked)
		}
		if repo.plain != 0 {
			t.Errorf("marked %v: the list of a caller with all data was read without the mark", marked)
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

// memberScopeRepo answers that nobody holds a full-data role.
type memberScopeRepo struct{ fullDataScopeRepo }

func (*memberScopeRepo) HasFullDataRole(context.Context, shared.ID, shared.ID) (bool, error) {
	return false, nil
}

// hiddenProgramScopeRepo answers that everybody holds a full-data role, and
// that a private program is hidden from them.
type hiddenProgramScopeRepo struct{ fullDataScopeRepo }

func (*hiddenProgramScopeRepo) HasHiddenAssets(context.Context, shared.ID, shared.ID) (bool, error) {
	return true, nil
}

// For everybody else the mark is not read, and the count is always asked for:
// the time of the answer must not tell of duplicates they cannot read. A
// scope that is missing or was not decided is not all data.
func TestListWithFacts_RestrictedCallerNeverReadsTheMark(t *testing.T) {
	tenant, user := shared.NewID().String(), shared.NewID().String()
	none := func(context.Context) datascope.Caller { return datascope.Caller{} }
	members := datascope.New(&memberScopeRepo{}, none, logger.NewNop())
	hidden := datascope.New(&hiddenProgramScopeRepo{}, none, logger.NewNop())
	allData := newFullDataEnforcer(&fullDataScopeRepo{})
	for name, c := range map[string]struct {
		caller   FilterCaller
		enforcer *datascope.Enforcer
	}{
		"member":                            {FilterCaller{TenantID: tenant, UserID: user}, members},
		"API key of a person with all data": {FilterCaller{TenantID: tenant, UserID: user, APIKey: true}, allData},
		"all data, a program hidden":        {FilterCaller{TenantID: tenant, UserID: user}, hidden},
		"administrator, a program hidden":   {FilterCaller{TenantID: tenant, UserID: user, IsAdmin: true}, hidden},
		"nobody":                            {FilterCaller{TenantID: tenant}, allData},
		"administrator without an enforcer": {FilterCaller{TenantID: tenant, UserID: user, IsAdmin: true}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			for _, marked := range []bool{false, true} {
				repo := &markedRepo{marked: marked}
				svc := NewVulnerabilityService(nil, repo, logger.NewNop())
				svc.SetDataScope(c.enforcer)
				if _, _, err := svc.ListFindingsWithFactsBySpec(context.Background(), c.caller, &filterspec.Spec{}, false); err != nil {
					t.Fatal(err)
				}
				if repo.plain != 1 || !repo.asked {
					t.Errorf("marked %v: %d lists without the mark, the count asked for %v, want 1 and true", marked, repo.plain, repo.asked)
				}
			}
		})
	}
}
