package easm

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

type reviewGate struct {
	review bool
	err    error
}

func (r reviewGate) GetScopeSettings(context.Context, string) (*tenant.ScopeSettings, error) {
	if r.err != nil {
		return nil, r.err
	}
	return &tenant.ScopeSettings{ReviewBeforeInventory: r.review}, nil
}

// Names a person pasted or imported that no scope entry covers follow
// "Review discovered assets first", as discovery does: off, they are
// discovered (in the inventory, passive only); on, unreadable or not wired,
// candidates. An existing record is never touched, and an unsolicited
// sensor report stays a candidate whatever the setting.
func TestHoldImportCandidates_FollowsTheReviewSetting(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		settings ScopeJoinSettings
		want     attribution.State
	}{
		"review off":  {reviewGate{review: false}, attribution.StateDiscovered},
		"review on":   {reviewGate{review: true}, attribution.StateCandidate},
		"read failed": {reviewGate{err: errors.New("db down")}, attribution.StateCandidate},
		"not wired":   {nil, attribution.StateCandidate},
	} {
		t.Run(name, func(t *testing.T) {
			store := newFakeScanStore()
			pasted := scanned("pasted.example.net", asset.AssetTypeDomain, false, true)
			existing := scanned("kept.example.net", asset.AssetTypeDomain, false, true)
			store.records[existing.ID.String()] = attribution.Record{State: attribution.StateRejected, HumanDecided: true}
			s := NewScanStamper(store, nil)
			if tc.settings != nil {
				s.SetSettings(tc.settings)
			}
			if err := s.HoldImportCandidates(ctx, shared.NewID(), []ingest.ScannedAsset{pasted, existing}); err != nil {
				t.Fatal(err)
			}
			if d := store.saved[pasted.ID.String()]; d.State != tc.want {
				t.Fatalf("pasted name = %+v, want %s", d, tc.want)
			}
			if _, ok := store.saved[existing.ID.String()]; ok {
				t.Fatal("an existing record was overwritten")
			}
		})
	}

	store := newFakeScanStore()
	s := NewScanStamper(store, nil)
	s.SetSettings(reviewGate{review: false})
	unsolicited := scanned("x.example.net", asset.AssetTypeDomain, false, true)
	if err := s.StampScanned(ctx, shared.NewID(), []ingest.ScannedAsset{unsolicited},
		ingest.ScanProvenance{SensorID: shared.NewID(), Unsolicited: true}); err != nil {
		t.Fatal(err)
	}
	if d := store.saved[unsolicited.ID.String()]; d.State != attribution.StateCandidate {
		t.Fatalf("unsolicited new name = %+v, want candidate with the review gate off", d)
	}
}
