package integration

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The unranked findings of an asset, by position: never a ranked or closed
// one, never another tenant's. The lock of an asset has one holder.
func TestReclassify_ListUnrankedByAssetAfter(t *testing.T) {
	fx := newLargeFixture(t)
	tid, other := fx.organization(t), fx.organization(t)
	aid := fx.old(t, tid, "unranked", 25)
	fx.exec(t, `UPDATE findings SET priority_version = $2 WHERE asset_id = $1 AND fingerprint IN ('unranked-2', 'unranked-3')`, aid.String(), fx.model)
	fx.exec(t, `UPDATE findings SET priority_version = NULL WHERE asset_id = $1 AND fingerprint = 'unranked-4'`, aid.String())
	fx.exec(t, `UPDATE findings SET status = 'resolved', resolved_at = now() WHERE asset_id = $1 AND fingerprint = 'unranked-5'`, aid.String())
	first, err := fx.findings.ListUnrankedByAssetAfter(t.Context(), tid, aid, shared.ID{}, fx.model, 20)
	if err != nil || len(first) != 20 {
		t.Fatalf("%d findings (%v), want a page of 20", len(first), err)
	}
	rest, err := fx.findings.ListUnrankedByAssetAfter(t.Context(), tid, aid, first[19].ID(), fx.model, 20)
	if err != nil || len(rest) != 2 {
		t.Fatalf("%d findings (%v), want the last 2 of 22", len(rest), err)
	}
	for _, f := range append(first, rest...) {
		if strings.Contains(" unranked-2 unranked-3 unranked-5 ", " "+f.Fingerprint()+" ") {
			t.Errorf("%s is ranked or closed", f.Fingerprint())
		}
	}
	if fs, err := fx.findings.ListUnrankedByAssetAfter(t.Context(), other, aid, shared.ID{}, fx.model, 20); err != nil || len(fs) != 0 {
		t.Errorf("another tenant reads %d findings (%v)", len(fs), err)
	}
	if ok, err := fx.scoring.AnyRanked(t.Context(), tid, aid, fx.model, fx.model+1); err != nil || !ok {
		t.Errorf("any ranked: %t (%v), want true", ok, err)
	}
	if ok, err := fx.scoring.AnyRanked(t.Context(), other, aid, 0, fx.model+1); err != nil || ok {
		t.Errorf("another tenant: %t (%v), want false", ok, err)
	}

	release, ok, err := fx.scoring.LockAsset(t.Context(), aid)
	if err != nil || !ok {
		t.Fatalf("lock: %t (%v)", ok, err)
	}
	if _, ok, err := fx.scoring.LockAsset(t.Context(), aid); err != nil || ok {
		t.Errorf("second lock: %t (%v), want none", ok, err)
	}
	release()
	again, ok, err := fx.scoring.LockAsset(t.Context(), aid)
	if err != nil || !ok {
		t.Fatalf("lock after release: %t (%v)", ok, err)
	}
	again()
}
