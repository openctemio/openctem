package ingest

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// batchAssetRepo also reads many assets at once and counts the reads.
type batchAssetRepo struct {
	*coverageAssetRepo
	single, batches int
	failFrom        int // the batch that fails, 0 for none
}

func (r *batchAssetRepo) GetByID(ctx context.Context, tenantID, id shared.ID) (*asset.Asset, error) {
	r.single++
	return r.coverageAssetRepo.GetByID(ctx, tenantID, id)
}

func (r *batchAssetRepo) GetByIDsFollowingMerges(_ context.Context, _ shared.ID, ids []shared.ID) (map[shared.ID]*asset.Asset, error) {
	r.batches++
	if r.batches == r.failFrom {
		return nil, errors.New("statement timeout")
	}
	out := map[shared.ID]*asset.Asset{}
	for _, id := range ids {
		if a := r.byID[id]; a != nil {
			out[id] = a
		}
	}
	return out, nil
}

func manyNames(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("n%d.a.example.com", i)
	}
	return out
}

// One query for each asset took most of the time of judging a large run.
func TestJudgedAssets_ReadInBatches(t *testing.T) {
	const names = 2500
	svc, repo := coverageService(t, CoverageAutoResolveEnforce, []string{"nuclei"}, manyNames(names)...)
	assets := &batchAssetRepo{coverageAssetRepo: svc.assetRepo.(*coverageAssetRepo)}
	svc.assetRepo = assets
	if out := svc.EvaluateCommandCoverage(context.Background(), shared.NewID(), shared.NewID()); len(out.Resolved) != len(repo.stale) {
		t.Fatalf("resolved %d of %d: %+v", len(out.Resolved), len(repo.stale), out)
	}
	if assets.single != 0 || assets.batches != 3 {
		t.Fatalf("%d single reads and %d batches for %d assets, want 0 and 3", assets.single, assets.batches, names+1)
	}
}

// An asset that was not read is never taken as covered, and a batch that
// fails closes nothing, also not what an earlier batch read.
func TestJudgedAssets_NotReadClosesNothing(t *testing.T) {
	svc, repo := coverageService(t, CoverageAutoResolveEnforce, []string{"nuclei"}, manyNames(1500)...)
	svc.assetRepo = &batchAssetRepo{coverageAssetRepo: svc.assetRepo.(*coverageAssetRepo), failFrom: 2}
	out := svc.EvaluateCommandCoverage(context.Background(), shared.NewID(), shared.NewID())
	if len(repo.resolved) != 0 || out.Reason != coverageNoCoveredAssets {
		t.Fatalf("resolved %d, reason %q", len(repo.resolved), out.Reason)
	}
}
