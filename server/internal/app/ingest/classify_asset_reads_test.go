package ingest

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// classifyAssetRepo holds assets of several tenants and counts the reads.
type classifyAssetRepo struct {
	asset.Repository
	byID            map[shared.ID]*asset.Asset
	single, batches int
}

func (r *classifyAssetRepo) GetByID(_ context.Context, tenantID, id shared.ID) (*asset.Asset, error) {
	r.single++
	if a := r.byID[id]; a != nil && a.TenantID() == tenantID {
		return a, nil
	}
	return nil, asset.ErrAssetNotFound
}

func (r *classifyAssetRepo) GetByIDsFollowingMerges(_ context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]*asset.Asset, error) {
	r.batches++
	out := map[shared.ID]*asset.Asset{}
	for _, id := range ids {
		if a := r.byID[id]; a != nil && a.TenantID() == tenantID {
			out[id] = a
		}
	}
	return out, nil
}

// findingsOnAssets makes n findings, each on its own asset of assetTenant.
func findingsOnAssets(t *testing.T, repo *classifyAssetRepo, tenantID, assetTenant shared.ID, n int) []*vulnerability.Finding {
	t.Helper()
	out := make([]*vulnerability.Finding, 0, n)
	for i := 0; i < n; i++ {
		a, err := asset.NewAsset("host-"+shared.NewID().String(), asset.AssetTypeHost, asset.CriticalityHigh)
		if err != nil {
			t.Fatal(err)
		}
		a.SetTenantID(assetTenant)
		repo.byID[a.ID()] = a
		f, err := vulnerability.NewFinding(tenantID, a.ID(), vulnerability.FindingSourceSecret, "betterleaks", vulnerability.SeverityHigh, "test finding")
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, f)
	}
	return out
}

// Classifying a batch of findings reads their assets with one query, however
// many assets the batch names.
func TestEnrichAndClassify_AssetReadsIndependentOfN(t *testing.T) {
	for _, n := range []int{1, 60} {
		repo := &classifyAssetRepo{byID: map[shared.ID]*asset.Asset{}}
		tenant := shared.NewID()
		findings := findingsOnAssets(t, repo, tenant, tenant, n)
		p := NewFindingProcessor(&stubFindingRepository{}, nil, repo, logger.NewNop())
		p.SetPriorityClassifier(&stubEnrichClassifier{})
		c := p.enrichAndClassify(context.Background(), tenant, findings)
		if len(c.assets) != n {
			t.Fatalf("n=%d: %d assets for classification", n, len(c.assets))
		}
		if repo.single != 0 || repo.batches != 1 {
			t.Fatalf("n=%d: %d single reads and %d batches, want 0 and 1", n, repo.single, repo.batches)
		}
	}
}

// An asset of another tenant is never classification context.
func TestEnrichAndClassify_OtherTenantAssetNotLoaded(t *testing.T) {
	repo := &classifyAssetRepo{byID: map[shared.ID]*asset.Asset{}}
	own, other := shared.NewID(), shared.NewID()
	findings := findingsOnAssets(t, repo, own, other, 3)
	p := NewFindingProcessor(&stubFindingRepository{}, nil, repo, logger.NewNop())
	p.SetPriorityClassifier(&stubEnrichClassifier{})
	if c := p.enrichAndClassify(context.Background(), own, findings); len(c.assets) != 0 {
		t.Fatalf("%d assets of another tenant loaded", len(c.assets))
	}
}
