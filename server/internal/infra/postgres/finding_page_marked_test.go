package postgres

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// The count of marked duplicates, with its filter and the filter's arguments,
// is in the statement of a page only when a finding of the page has one.
func TestPageFacts_CountOnlyForAMarkedPage(t *testing.T) {
	tenant, user := shared.NewID(), shared.NewID()
	actor, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: tenant, UserID: user,
		Has: func(string) bool { return true }, Scope: &shared.DataScope{TenantID: tenant, UserID: user}})
	if err != nil {
		t.Fatal(err)
	}
	w, err := filterspec.Compile(&filterspec.Spec{}, vulnerability.FindingFields, actor)
	if err != nil {
		t.Fatal(err)
	}
	ids := []shared.ID{shared.NewID()}
	with, withArgs := pageFactsSQL(w, tenant, ids, true)
	without, withoutArgs := pageFactsSQL(w, tenant, ids, false)
	for _, part := range []string{"duplicate_of", "'Duplicates'", w.SQL} {
		if !strings.Contains(with, part) {
			t.Errorf("the statement of a page with a marked duplicate has no %.40q", part)
		}
		if strings.Contains(without, part) {
			t.Errorf("the statement of a page without one has %.40q", part)
		}
	}
	if len(withArgs)-len(withoutArgs) != len(w.Args) || len(w.Args) == 0 {
		t.Errorf("%d arguments with the count, %d without, the filter has %d", len(withArgs), len(withoutArgs), len(w.Args))
	}
}

// Where a round starts is a read of a finding's whole timeline: the statement
// of a list does not make it for every row.
func TestPageFacts_ListReadsNoRound(t *testing.T) {
	list, _ := pageFactsSQL(nil, shared.NewID(), []shared.ID{shared.NewID()}, false)
	if strings.Contains(list, "round_at") {
		t.Error("the statement of a list reads where each finding's round starts")
	}
}

// A select list that changed its beginning is refused, not read with a column
// too few.
func TestWithMarked_NeedsItsPlace(t *testing.T) {
	if q, err := withMarked("\n\t\tSELECT id, x FROM findings"); err != nil || !strings.HasPrefix(q, "SELECT EXISTS(") || !strings.HasSuffix(q, "), id, x FROM findings") {
		t.Errorf("withMarked = %q, %v", q, err)
	}
	if q, err := withMarked("WITH y AS (SELECT 1) SELECT id FROM findings"); err == nil {
		t.Errorf("a list with another beginning gives %q", q)
	}
}
