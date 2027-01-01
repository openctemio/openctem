package ingest

import (
	"testing"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// What a report adds to an asset (page captures) goes to the machine it
// landed on, not to the one that has the generic name.
func TestLandedOn(t *testing.T) {
	stored := map[string]*asset.Asset{}
	for _, name := range []string{"localhost", "web01"} {
		a, err := asset.NewAsset(name, asset.AssetTypeHost, asset.CriticalityMedium)
		if err != nil {
			t.Fatal(err)
		}
		stored[name] = a
	}
	other := shared.NewID()
	refs := map[string]shared.ID{"r1": other}
	host := func(id, name string) *ctis.Asset { return &ctis.Asset{ID: id, Type: ctis.AssetTypeHost, Value: name} }
	for _, c := range []struct {
		ca   *ctis.Asset
		want shared.ID
		ok   bool
	}{
		{host("r1", "localhost"), other, true},
		{host("r2", "localhost"), shared.ID{}, false},
		{host("r2", "web01"), stored["web01"].ID(), true},
		{host("", "web01"), stored["web01"].ID(), true},
		{host("r2", "web02"), shared.ID{}, false},
	} {
		if got, ok := landedOn(c.ca, stored, refs); got != c.want || ok != c.ok {
			t.Errorf("landedOn(%s %s) = %s %v, want %s %v", c.ca.ID, c.ca.Value, got, ok, c.want, c.ok)
		}
	}
}
