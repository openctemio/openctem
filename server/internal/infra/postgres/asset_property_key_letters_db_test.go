package postgres

import (
	"context"
	"testing"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// An asset made with property names in any language is saved and read back
// with the same names. A name with U+1E00 used to be refused by the database.
func TestCreateAsset_PropertyNamesKeepTheirLetters_DB(t *testing.T) {
	fx := newSevFixture(t)
	ctx := context.Background()
	repo := NewAssetRepository(&DB{DB: fx.db})
	svc := assetapp.NewAssetService(repo, logger.NewNop())
	made, err := svc.CreateAsset(ctx, assetapp.CreateAssetInput{
		TenantID: fx.tenant.String(), Name: "letters-" + fx.tenant.String()[:8], Type: "host", Criticality: "medium",
		Properties: map[string]any{"Địa điểm": "Hà Nội", "\u1e00rea": "north", "bad\xffkey": "kept", "rackUnit": "12"},
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	stored, err := repo.GetByID(ctx, fx.tenant, made.ID())
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"Địa điểm": "Hà Nội", "\u1e00rea": "north", "bad\ufffdkey": "kept", "rack_unit": "12"} {
		if got := stored.Properties()[k]; got != want {
			t.Errorf("property %q = %v, want %q (stored %v)", k, got, want, stored.Properties())
		}
	}
}
