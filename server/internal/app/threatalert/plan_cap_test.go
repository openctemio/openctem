package threatalert

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/threatalert"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// capStore answers what plan reads for one vulnerability with more
// affected assets than an alert holds, and records what is saved.
type capStore struct {
	threatalert.PlannerStore
	assets []threatalert.Asset
	saved  int
}

func (s *capStore) TenantState(_ context.Context, id shared.ID) (threatalert.TenantState, error) {
	now := time.Now()
	return threatalert.TenantState{TenantID: id, BaselineAt: &now}, nil
}

func (s *capStore) CardsGrouping(context.Context, []string) (map[string]string, error) {
	return map[string]string{}, nil
}

func (s *capStore) Vuln(_ context.Context, id string, _ time.Time) (*threatalert.Vuln, error) {
	at := time.Now()
	return &threatalert.Vuln{ID: id, Severity: "high", LastEventAt: &at}, nil
}

func (s *capStore) AlertByVuln(context.Context, shared.ID, string) (*threatalert.Alert, error) {
	return nil, nil
}

func (s *capStore) AffectedAssets(context.Context, shared.ID, string) ([]threatalert.Asset, error) {
	return s.assets, nil
}

func (s *capStore) SaveAlert(_ context.Context, a *threatalert.Alert, assets []threatalert.Asset) error {
	s.saved = len(assets)
	a.ID = shared.NewID()
	return nil
}

// An organization with more affected assets than an alert holds gets an
// alert on the first MaxAssets (confirmed first), counted as truncated.
func TestPlanHoldsAtMostMaxAssets(t *testing.T) {
	n := threatalert.MaxAssets + 3
	assets := make([]threatalert.Asset, n)
	for i := range assets {
		assets[i] = threatalert.Asset{AssetID: shared.NewID(), Name: shared.NewID().String(), Kind: threatalert.MatchPossible}
	}
	assets[0].Kind, assets[0].Confidence = threatalert.MatchConfirmed, 100
	st := &capStore{assets: assets}
	p := NewPlanner(st, nil, logger.NewNop())
	org := shared.NewID()
	var stats Stats
	rs := &runState{policies: map[shared.ID]*policy{org: {active: true,
		settings: tenant.EmergingThreatSettings{}.Effective(), loc: time.UTC}}, touched: map[shared.ID]bool{}, st: &stats}
	if err := p.plan(context.Background(), rs, org, "CVE-2099-0001", false); err != nil {
		t.Fatal(err)
	}
	if st.saved != threatalert.MaxAssets || stats.Truncated != 1 {
		t.Fatalf("saved %d assets, truncated %d; want %d and 1", st.saved, stats.Truncated, threatalert.MaxAssets)
	}
}
