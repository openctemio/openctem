package scan

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// POST /scans/quick asset_ids: the server names the assets, as on POST
// /scans. An id the caller may not scan (outside their act scope, another
// tenant's, unknown) refuses the request before anything is stored (the
// service holds no repository here: a store attempt would panic).
func TestQuickScanAssetIDs(t *testing.T) {
	tenant, creator := shared.NewID(), shared.NewID()
	mine, hidden := shared.NewID(), shared.NewID()
	gate := &assetGate{tenant: tenant, names: map[shared.ID][]string{
		mine:   {"app.example.com"},
		hidden: {"secret.example.com"},
	}}
	act := &stubActScope{assets: map[shared.ID]bool{hidden: true}}
	svc := &Service{actScope: act, attributionGate: gate, logger: logger.NewNop()}
	ctx := context.Background()
	in := func(ids ...string) QuickScanInput {
		return QuickScanInput{TenantID: tenant.String(), ScannerName: "nuclei", AssetIDs: ids, CreatedBy: creator.String()}
	}

	for name, ids := range map[string][]string{
		"outside the caller's scope": {mine.String(), hidden.String()},
		"another tenant's":           {shared.NewID().String()},
	} {
		if _, err := svc.QuickScan(ctx, in(ids...)); !errors.Is(err, errScanAssetsUnavailable) {
			t.Fatalf("%s: err = %v, want the one unavailable answer", name, err)
		}
	}
	if got := act.got[len(act.got)-1]; got.FallbackUser == nil || *got.FallbackUser != creator {
		t.Fatalf("act scope checked for %v, want the caller", got.FallbackUser)
	}
	// Nothing to scan: neither targets nor assets.
	if _, err := svc.QuickScan(ctx, in()); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("no targets: err = %v, want a validation error", err)
	}
}

// A zone or profile that is not the tenant's refuses the quick scan before
// anything is stored.
func TestQuickScanForeignZoneAndProfile(t *testing.T) {
	tenant := shared.NewID()
	svc := &Service{logger: logger.NewNop()}
	base := QuickScanInput{TenantID: tenant.String(), ScannerName: "nuclei", Targets: []string{"app.example.com"}}

	zone := base
	zone.ScanZoneID = shared.NewID().String()
	if _, err := svc.QuickScan(context.Background(), zone); !errors.Is(err, ErrSelectedZoneNotFound) {
		t.Fatalf("foreign zone: err = %v", err)
	}
	profile := base
	profile.ProfileID = shared.NewID().String()
	if _, err := svc.QuickScan(context.Background(), profile); err == nil {
		t.Fatal("a profile the tenant cannot use must refuse the quick scan")
	}
}
