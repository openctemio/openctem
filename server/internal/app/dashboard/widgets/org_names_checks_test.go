package widgets

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// nameChecks is a FactReader with only the two reads that decide names.
type nameChecks struct {
	dashboard.FactReader
	assets    func(context.Context) (map[shared.ID]bool, error)
	campaigns func(context.Context) ([]shared.ID, error)
}

func (f nameChecks) VisibleAssets(ctx context.Context, _ dashboard.ReadScope, _ []shared.ID) (map[shared.ID]bool, error) {
	return f.assets(ctx)
}

func (f nameChecks) ActiveCampaignIDs(ctx context.Context, _ dashboard.ReadScope) ([]shared.ID, error) {
	return f.campaigns(ctx)
}

func TestSeenNames_ChecksRunTogether(t *testing.T) {
	asset, campaign := shared.NewID(), shared.NewID()
	started := make(chan struct{})
	s := &Service{facts: nameChecks{
		assets: func(context.Context) (map[shared.ID]bool, error) {
			select {
			case <-started:
				return map[shared.ID]bool{asset: true}, nil
			case <-time.After(5 * time.Second):
				return nil, errors.New("the campaign check did not start")
			}
		},
		campaigns: func(context.Context) ([]shared.ID, error) {
			close(started)
			return []shared.ID{campaign}, nil
		},
	}}
	seen, err := s.seenNames(context.Background(), dashboard.ReadScope{}, []shared.ID{asset}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !seen.visible[asset] || !seen.campaigns[campaign.String()] {
		t.Errorf("seen = %+v", seen)
	}
}

// A check that fails or panics fails the read; what the other check answered
// is not used.
func TestSeenNames_AFailedCheckShowsNoName(t *testing.T) {
	asset, campaign := shared.NewID(), shared.NewID()
	boom := errors.New("boom")
	assetsOK := func(context.Context) (map[shared.ID]bool, error) { return map[shared.ID]bool{asset: true}, nil }
	campaignsOK := func(context.Context) ([]shared.ID, error) { return []shared.ID{campaign}, nil }
	for name, facts := range map[string]nameChecks{
		"asset check fails": {campaigns: campaignsOK,
			assets: func(context.Context) (map[shared.ID]bool, error) { return map[shared.ID]bool{asset: true}, boom }},
		"campaign check fails": {assets: assetsOK,
			campaigns: func(context.Context) ([]shared.ID, error) { return []shared.ID{campaign}, boom }},
		"asset check panics": {campaigns: campaignsOK,
			assets: func(context.Context) (map[shared.ID]bool, error) { panic("boom") }},
		"campaign check panics": {assets: assetsOK,
			campaigns: func(context.Context) ([]shared.ID, error) { panic("boom") }},
	} {
		s := &Service{facts: facts}
		seen, err := s.seenNames(context.Background(), dashboard.ReadScope{}, []shared.ID{asset}, true)
		if err == nil {
			t.Errorf("%s: no error", name)
		}
		if len(seen.visible) > 0 || len(seen.campaigns) > 0 {
			t.Errorf("%s: names kept: %+v", name, seen)
		}
	}
}
