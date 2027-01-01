package postgres

import (
	"context"
	"net/url"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

func (f *coverageFixture) hold(t *testing.T, id shared.ID) {
	t.Helper()
	f.exec(t, `UPDATE findings SET verification_state = 'held', hold_reasons = '{edge_block_page}' WHERE id = $1`, id.String())
}

// has_findings selects by the same rule as each row's finding_count: a held
// finding is in neither.
func TestHasFindingsMatchesFindingCount_DB(t *testing.T) {
	f := newCoverageFixture(t)
	other := newCoverageFixture(t)
	repo := NewAssetRepository(&DB{DB: f.db})
	f.hold(t, f.finding(t, f.host, "nuclei", shared.NewID().String(), nil))
	f.finding(t, f.otherHost, "nuclei", shared.NewID().String(), nil)
	other.finding(t, other.host, "nuclei", shared.NewID().String(), nil)

	for _, has := range []bool{true, false} {
		res, err := repo.List(context.Background(), asset.NewFilter().WithTenantID(f.tenant.String()).WithHasFindings(has),
			asset.NewListOptions(), pagination.New(1, 100))
		if err != nil {
			t.Fatal(err)
		}
		var ids []shared.ID
		for _, a := range res.Data {
			ids = append(ids, a.ID())
			if (a.FindingCount() > 0) != has {
				t.Errorf("has_findings=%v lists an asset with finding_count %d", has, a.FindingCount())
			}
		}
		if slices.Contains(ids, f.otherHost) != has || slices.Contains(ids, f.host) == has {
			t.Errorf("has_findings=%v lists %v", has, ids)
		}
		if slices.Contains(ids, other.host) {
			t.Error("another organization's asset listed")
		}
	}
}

// The number held is counted over what the list's filter selects, open
// findings of this organization only.
func TestCountHeldWhere_DB(t *testing.T) {
	f := newCoverageFixture(t)
	other := newCoverageFixture(t)
	repo := NewFindingRepository(&DB{DB: f.db})
	add := func(x *coverageFixture) shared.ID {
		return x.finding(t, x.host, "nuclei", shared.NewID().String(), nil)
	}
	f.hold(t, add(f))
	add(f)
	closed := add(f)
	f.hold(t, closed)
	f.exec(t, `UPDATE findings SET status = 'resolved', resolved_at = now() WHERE id = $1`, closed.String())
	other.hold(t, add(other))

	for query, want := range map[string]int64{"": 1, "severity=high": 1, "severity=low": 0} {
		values, _ := url.ParseQuery(query)
		spec, err := filterspec.ParseValues(values, vulnerability.FindingFields, filterspec.Options{})
		if err != nil {
			t.Fatal(err)
		}
		w, err := filterspec.Compile(vulnerability.WithFindingDefaults(spec), vulnerability.FindingFields,
			filterspec.SystemActor(f.tenant, "held count test"))
		if err != nil {
			t.Fatal(err)
		}
		n, err := repo.CountHeldWhere(context.Background(), w)
		if err != nil || n != want {
			t.Errorf("%q: %d held, %v; want %d", query, n, err, want)
		}
		// The list reads the same number with its total.
		_, _, notes, err := repo.ListWhereNoted(context.Background(), w, pagination.New(1, 1), true, false)
		if err != nil || notes.Held != want {
			t.Errorf("%q: the list noted %d held, %v; want %d", query, notes.Held, err, want)
		}
	}
}
