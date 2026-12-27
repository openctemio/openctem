package integration

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ListOpenByAssetAfter walks the open findings of one asset once each, by
// position: never a closed one, another asset's or another tenant's.
func TestReclassify_ListOpenByAssetAfter(t *testing.T) {
	fx := newScoringFixture(t)
	ctx := context.Background()
	tid, other := fx.newTenant(t), fx.newTenant(t)
	aid := fx.newLargeAsset(t, tid, "walk", 25, "{P0,P3}")
	fx.newLargeAsset(t, tid, "walk-other", 5, "{P0,P3}")
	if _, err := fx.db.ExecContext(ctx, `UPDATE findings SET status = 'resolved', resolved_at = now()
		WHERE asset_id = $1 AND fingerprint IN ('walk-1', 'walk-13')`, aid.String()); err != nil {
		t.Fatal(err)
	}
	seen := map[shared.ID]bool{}
	var after shared.ID
	for pages := 0; ; pages++ {
		fs, err := fx.findings.ListOpenByAssetAfter(ctx, tid, aid, after, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs {
			if seen[f.ID()] || f.AssetID() != aid || f.Status().IsClosed() || f.ID().String() <= after.String() {
				t.Fatalf("finding %s (asset %s, %s) read twice, out of order or not of this list", f.ID(), f.AssetID(), f.Status())
			}
			seen[f.ID()] = true
			after = f.ID()
		}
		if len(fs) < 10 {
			break
		}
		if pages > 5 {
			t.Fatal("does not end")
		}
	}
	if len(seen) != 23 {
		t.Fatalf("read %d findings, want the 23 open ones", len(seen))
	}
	if fs, err := fx.findings.ListOpenByAssetAfter(ctx, other, aid, shared.ID{}, 10); err != nil || len(fs) != 0 {
		t.Fatalf("another tenant reads %d findings (err %v)", len(fs), err)
	}
}
