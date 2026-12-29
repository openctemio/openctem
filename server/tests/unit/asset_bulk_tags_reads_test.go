package unit

import (
	"context"
	"fmt"
	"testing"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// bulkTagAssetRepo also reads many assets at once and counts the batches.
type bulkTagAssetRepo struct {
	*MockAssetRepository
	batches int
}

func (r *bulkTagAssetRepo) GetByIDsFollowingMerges(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]*asset.Asset, error) {
	r.batches++
	out := map[shared.ID]*asset.Asset{}
	for _, id := range ids {
		if a := r.assets[id.String()]; a != nil && a.TenantID() == tenantID {
			out[id] = a
		}
	}
	return out, nil
}

func seedTaggedAssets(t *testing.T, repo *MockAssetRepository, tenantID shared.ID, n int) []string {
	t.Helper()
	ids := make([]string, 0, n)
	for i := 0; i < n; i++ {
		a, err := asset.NewAsset(fmt.Sprintf("host-%d-%s", i, shared.NewID()), asset.AssetTypeHost, asset.CriticalityLow)
		if err != nil {
			t.Fatal(err)
		}
		a.SetTenantID(tenantID)
		a.SetStoredTags([]string{"prod"})
		repo.assets[a.ID().String()] = a
		ids = append(ids, a.ID().String())
	}
	return ids
}

// A bulk tag change reads the stored tags of all named assets with one query:
// a change that is already applied makes no further read.
func TestBulkChangeAssetTags_ReadsIndependentOfN(t *testing.T) {
	for _, n := range []int{1, assetapp.MaxBulkTagAssets} {
		repo := &bulkTagAssetRepo{MockAssetRepository: NewMockAssetRepository()}
		svc := assetapp.NewAssetService(repo, logger.NewNop())
		tenantID := shared.NewID()
		ids := seedTaggedAssets(t, repo.MockAssetRepository, tenantID, n)
		res, err := svc.BulkChangeAssetTags(context.Background(), tenantID.String(), assetapp.BulkTagChangeInput{AssetIDs: ids, Add: []string{"prod"}})
		if err != nil {
			t.Fatal(err)
		}
		if res.Unchanged != n {
			t.Fatalf("n=%d: %+v", n, res)
		}
		if repo.getCalls != 0 || repo.batches != 1 {
			t.Fatalf("n=%d: %d single reads and %d batches, want 0 and 1", n, repo.getCalls, repo.batches)
		}
	}
}

// Assets of another tenant are never changed: they count as failed.
func TestBulkChangeAssetTags_OtherTenantAssetsFail(t *testing.T) {
	repo := &bulkTagAssetRepo{MockAssetRepository: NewMockAssetRepository()}
	svc := assetapp.NewAssetService(repo, logger.NewNop())
	own, other := shared.NewID(), shared.NewID()
	mine := seedTaggedAssets(t, repo.MockAssetRepository, own, 2)
	theirs := seedTaggedAssets(t, repo.MockAssetRepository, other, 2)
	res, err := svc.BulkChangeAssetTags(context.Background(), own.String(), assetapp.BulkTagChangeInput{AssetIDs: append(mine, theirs...), Add: []string{"new"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Updated != 2 || res.Failed != 2 {
		t.Fatalf("%+v, want 2 updated and 2 failed", res)
	}
	for _, id := range theirs {
		if tags := repo.assets[id].Tags(); len(tags) != 1 || tags[0] != "prod" {
			t.Fatalf("asset of another tenant changed: %v", tags)
		}
	}
}
