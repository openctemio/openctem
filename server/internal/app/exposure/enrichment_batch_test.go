package exposure

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	exposuredom "github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// countingAssetRepo also reads many assets at once and counts the reads.
type countingAssetRepo struct {
	fakeAssetRepo
	single, batches int
}

func (r *countingAssetRepo) GetByID(ctx context.Context, tenantID, id shared.ID) (*asset.Asset, error) {
	r.single++
	return r.fakeAssetRepo.GetByID(ctx, tenantID, id)
}

func (r *countingAssetRepo) GetByIDsFollowingMerges(_ context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]*asset.Asset, error) {
	r.batches++
	out := map[shared.ID]*asset.Asset{}
	for _, id := range ids {
		if a := r.assets[id]; a != nil && a.TenantID() == tenantID {
			out[id] = a
		}
	}
	return out, nil
}

// A page of exposures loads its assets with one query, whatever its size.
func TestEnrichBatch_AssetReadsIndependentOfPageSize(t *testing.T) {
	for _, n := range []int{1, 40} {
		tenantID := shared.NewID()
		repo := &countingAssetRepo{fakeAssetRepo: fakeAssetRepo{assets: map[shared.ID]*asset.Asset{}}}
		events := make([]*exposuredom.ExposureEvent, 0, n)
		for i := 0; i < n; i++ {
			a := mustAsset(t, tenantID, asset.CriticalityHigh, asset.ExposurePublic)
			repo.assets[a.ID()] = a
			aid := a.ID()
			ev := mustEvent(t, tenantID, exposuredom.EventTypePortOpen, nil)
			ev.SetAssetID(&aid)
			events = append(events, ev)
		}
		out := NewExposureEnricher(repo, logger.NewNop()).EnrichBatch(context.Background(), tenantID, events)
		for _, ev := range events {
			if out[ev.ID()].EffectiveCriticality != string(asset.CriticalityHigh) {
				t.Fatalf("n=%d: event %s lacks its asset signal", n, ev.ID())
			}
		}
		if repo.single != 0 || repo.batches != 1 {
			t.Fatalf("n=%d: %d single reads and %d batches, want 0 and 1", n, repo.single, repo.batches)
		}
	}
}

// An asset of another tenant gives no asset signal.
func TestEnrichBatch_OtherTenantAssetNotUsed(t *testing.T) {
	own, other := shared.NewID(), shared.NewID()
	foreign := mustAsset(t, other, asset.CriticalityCritical, asset.ExposurePublic)
	repo := &countingAssetRepo{fakeAssetRepo: fakeAssetRepo{assets: map[shared.ID]*asset.Asset{foreign.ID(): foreign}}}
	aid := foreign.ID()
	ev := mustEvent(t, own, exposuredom.EventTypePortOpen, nil)
	ev.SetAssetID(&aid)
	out := NewExposureEnricher(repo, logger.NewNop()).EnrichBatch(context.Background(), own, []*exposuredom.ExposureEvent{ev})
	if enr := out[ev.ID()]; enr.EffectiveCriticality != "" || enr.IsInternetAccessible != nil {
		t.Fatalf("asset of another tenant used: %+v", enr)
	}
}
