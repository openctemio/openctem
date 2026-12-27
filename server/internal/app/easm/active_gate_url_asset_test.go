package easm

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A rejected URL asset is refused however the URL is typed; another URL of the
// same host, and another organization, are not touched by it.
func TestActiveGate_BlockedTargets_URLAsset(t *testing.T) {
	f := newGateFixture(t)
	g := NewActiveGate(f, f, f, f)
	g.SetManagedService(true)
	f.record(f.add(t, "https://app.scoped.com/Portal", asset.AssetTypeApplication), attribution.StateRejected, true)
	refused := []string{"https://app.scoped.com/Portal", "https://app.scoped.com/Portal/", "https://APP.scoped.com:443/Portal", "https://user@app.scoped.com/Portal?x=1"}
	free := "https://app.scoped.com/other"
	got, err := g.BlockedTargets(context.Background(), f.tenant, append([]string{free}, refused...))
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range refused {
		if got[target] != attribution.StateRejected {
			t.Errorf("%s: %q, want rejected", target, got[target])
		}
	}
	if s, no := got[free]; no {
		t.Errorf("%s refused: %s", free, s)
	}
	other, err := g.BlockedTargets(context.Background(), shared.NewID(), refused[1:2])
	if err != nil || other[refused[1]] == attribution.StateRejected {
		t.Errorf("another organization reads this one's asset: %v (%v)", other, err)
	}
}
