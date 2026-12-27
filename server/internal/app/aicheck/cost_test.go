package aicheck

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	aicheckdom "github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type costStore struct {
	aicheckdom.Store
	s aicheckdom.Stored
}

func (s costStore) Get(context.Context, shared.ID, shared.ID) (*aicheckdom.Stored, error) {
	return &s.s, nil
}

type costReads struct {
	aicheckdom.Reads
	e aicheckdom.Estimate
}

func (r costReads) Estimate(context.Context, shared.ID, shared.ID) (aicheckdom.Estimate, error) {
	return r.e, nil
}

func (costReads) WithoutGround(context.Context, shared.ID, shared.ID, *shared.DataScope) ([]aicheckdom.KindWithoutGround, error) {
	return nil, nil
}

type month struct{ m *aicheckdom.Month }

func (m month) Month(context.Context, shared.ID) (*aicheckdom.Month, error) { return m.m, nil }

// Before the start the person reads by how much the month's budget is short, and
// when there is a new one. The check's own limit is another number: they set that
// themselves.
func TestCost_SaysHowMuchIsMissing(t *testing.T) {
	renews := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		limit, used int64
		month       *aicheckdom.Month
		fits        bool
		short       int64
		limitShort  int64
	}{
		"enough":                  {limit: 40_000_000, month: &aicheckdom.Month{Left: 30_000_000, RenewsAt: renews}, fits: true},
		"no limit for the month":  {limit: 40_000_000, fits: true},
		"the month is short":      {limit: 40_000_000, month: &aicheckdom.Month{Left: 1_000_000, RenewsAt: renews}, short: 25_000_000},
		"nothing left":            {limit: 40_000_000, month: &aicheckdom.Month{RenewsAt: renews}, short: 26_000_000},
		"its own limit is short":  {limit: 30_000_000, used: 5_000_000, month: &aicheckdom.Month{Left: 30_000_000, RenewsAt: renews}, limitShort: 1_000_000},
		"no limit of its own yet": {month: &aicheckdom.Month{Left: 30_000_000, RenewsAt: renews}},
	} {
		t.Run(name, func(t *testing.T) {
			me := Caller{Tenant: shared.NewID(), Person: shared.NewID()}
			store := costStore{s: aicheckdom.Stored{LimitTokens: tc.limit, UsedTokens: tc.used, StartedBy: me.Person}}
			k := NewChecks(store, costReads{e: aicheckdom.Estimate{Questions: 13_000, Tokens: 26_000_000}}, nil, nil)
			k.SetBudgets(month{tc.month})
			got, err := k.Cost(t.Context(), me, shared.NewID())
			require.NoError(t, err)
			require.Equal(t, tc.fits, got.Fits)
			require.Equal(t, tc.short, got.BudgetShort)
			require.Equal(t, tc.limitShort, got.LimitShort)
			require.Equal(t, tc.month, got.Month)
		})
	}
}
