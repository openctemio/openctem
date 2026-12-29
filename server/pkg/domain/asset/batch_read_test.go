package asset

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// countingRepo holds assets of several tenants and counts the queries.
type countingRepo struct {
	byID            map[shared.ID]*Asset
	single, batches int
	batchErr        error
}

func (r *countingRepo) GetByID(_ context.Context, tenantID, id shared.ID) (*Asset, error) {
	r.single++
	if a := r.byID[id]; a != nil && a.TenantID() == tenantID {
		return a, nil
	}
	return nil, ErrAssetNotFound
}

// singleOnly is a repository without the batch read.
type singleOnly struct{ repo *countingRepo }

func (r singleOnly) GetByID(ctx context.Context, tenantID, id shared.ID) (*Asset, error) {
	return r.repo.GetByID(ctx, tenantID, id)
}

func (r *countingRepo) GetByIDsFollowingMerges(_ context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]*Asset, error) {
	r.batches++
	if r.batchErr != nil {
		return nil, r.batchErr
	}
	if len(ids) > MaxBatchRead {
		return nil, errors.New("list too long")
	}
	out := map[shared.ID]*Asset{}
	for _, id := range ids {
		if a := r.byID[id]; a != nil && a.TenantID() == tenantID {
			out[id] = a
		}
	}
	return out, nil
}

func seedAssets(t *testing.T, r *countingRepo, tenantID shared.ID, n int) []shared.ID {
	t.Helper()
	ids := make([]shared.ID, 0, n)
	for i := 0; i < n; i++ {
		a, err := NewAsset("host-"+shared.NewID().String(), AssetTypeHost, CriticalityLow)
		if err != nil {
			t.Fatal(err)
		}
		a.SetTenantID(tenantID)
		r.byID[a.ID()] = a
		ids = append(ids, a.ID())
	}
	return ids
}

// The number of queries does not grow with the number of assets: one per
// MaxBatchRead ids, none per asset.
func TestLoadByIDs_QueryCountIndependentOfN(t *testing.T) {
	for _, tc := range []struct{ n, batches int }{{1, 1}, {50, 1}, {MaxBatchRead, 1}, {2*MaxBatchRead + 1, 3}} {
		repo := &countingRepo{byID: map[shared.ID]*Asset{}}
		tenant := shared.NewID()
		ids := seedAssets(t, repo, tenant, tc.n)
		got, err := LoadByIDs(context.Background(), repo, tenant, append(ids, ids[0]))
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != tc.n {
			t.Fatalf("n=%d: %d assets", tc.n, len(got))
		}
		if repo.single != 0 || repo.batches != tc.batches {
			t.Fatalf("n=%d: %d single reads and %d batches, want 0 and %d", tc.n, repo.single, repo.batches, tc.batches)
		}
	}
}

// Ids of another tenant are never returned, on either path.
func TestLoadByIDs_OtherTenantNotReturned(t *testing.T) {
	repo := &countingRepo{byID: map[shared.ID]*Asset{}}
	own, other := shared.NewID(), shared.NewID()
	mine := seedAssets(t, repo, own, 3)
	theirs := seedAssets(t, repo, other, 3)
	for name, r := range map[string]SingleReader{"batch": repo, "one by one": singleOnly{repo}} {
		got, err := LoadByIDs(context.Background(), r, own, append(append([]shared.ID{}, mine...), theirs...))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got) != len(mine) {
			t.Fatalf("%s: %d assets, want %d", name, len(got), len(mine))
		}
		for id, a := range got {
			if a.TenantID() != own {
				t.Fatalf("%s: asset %s of another tenant", name, id)
			}
		}
		none, err := LoadByIDs(context.Background(), r, other, mine)
		if err != nil || len(none) != 0 {
			t.Fatalf("%s: other tenant reads %d of mine, %v", name, len(none), err)
		}
	}
}

// A read error is returned, not taken for "asset gone".
func TestLoadByIDs_ErrorReturned(t *testing.T) {
	repo := &countingRepo{byID: map[shared.ID]*Asset{}, batchErr: errors.New("statement timeout")}
	tenant := shared.NewID()
	ids := seedAssets(t, repo, tenant, 2)
	if _, err := LoadByIDs(context.Background(), repo, tenant, ids); err == nil {
		t.Fatal("batch error swallowed")
	}
	if got, err := LoadByIDs(context.Background(), repo, tenant, nil); err != nil || len(got) != 0 || repo.batches != 1 {
		t.Fatalf("no ids: %d assets, %v, %d batches", len(got), err, repo.batches)
	}
}
