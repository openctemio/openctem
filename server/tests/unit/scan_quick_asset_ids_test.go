package unit

// Quick scan by asset id (the row and bulk Scan of the inventory): the
// server names the asset inside the caller's organization and data scope,
// puts it through the same ownership gate as a typed target, and a refused
// asset leaves no scan and no run behind.

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/actscope"
	scanservice "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// assetNamingGate names the tenant's assets by id and refuses the targets
// in blocked, as the ownership gate does for an asset marked not ours.
type assetNamingGate struct {
	allOwned
	tenant  shared.ID
	names   map[shared.ID][]string
	blocked map[string]attribution.State
}

func (g assetNamingGate) AssetTargets(_ context.Context, tenant shared.ID, ids []shared.ID) (map[shared.ID][]string, error) {
	out := map[shared.ID][]string{}
	if !tenant.Equals(g.tenant) {
		return out, nil
	}
	for _, id := range ids {
		if v, ok := g.names[id]; ok {
			out[id] = v
		}
	}
	return out, nil
}

func (g assetNamingGate) BlockedTargets(_ context.Context, _ shared.ID, targets []string) (map[string]attribution.State, error) {
	out := map[string]attribution.State{}
	for _, t := range targets {
		if s, ok := g.blocked[t]; ok {
			out[t] = s
		}
	}
	return out, nil
}

// actHidden refuses the assets in hidden: outside the caller's data scope.
type actHidden struct{ hidden map[shared.ID]bool }

func (a actHidden) Check(_ context.Context, in actscope.Input) (*actscope.Decision, error) {
	d := &actscope.Decision{RefusedTargets: map[string]string{}, RefusedAssets: map[shared.ID]bool{}}
	for _, id := range in.AssetIDs {
		if a.hidden[id] {
			d.RefusedAssets[id] = true
		}
	}
	return d, nil
}

func TestScanService_QuickScan_AssetID(t *testing.T) {
	tenant := shared.NewID()
	mine, outside, excluded, hidden, foreign := shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()
	gate := assetNamingGate{
		tenant: tenant,
		names: map[shared.ID][]string{
			mine:     {"app.example.com"},
			outside:  {"unlisted.example.com"},
			excluded: {"gone.example.com"},
			hidden:   {"secret.example.com"},
		},
		blocked: map[string]attribution.State{
			"unlisted.example.com": attribution.StateUnattributed,
			"gone.example.com":     attribution.StateRejected,
		},
	}
	svc, deps := newTestScanService(
		scanservice.WithAttributionGate(gate),
		scanservice.WithActScope(actHidden{hidden: map[shared.ID]bool{hidden: true}}),
	)
	deps.toolRepo.addTool("nuclei", true)
	quick := func(ids ...string) scanservice.QuickScanInput {
		return scanservice.QuickScanInput{TenantID: tenant.String(), ScannerName: "nuclei", AssetIDs: ids}
	}

	// One asset id: one scan, one run, and that asset is the only target.
	res, err := svc.QuickScan(context.Background(), quick(mine.String()))
	if err != nil {
		t.Fatalf("quick scan of one asset: %v", err)
	}
	sc := deps.scanRepo.scans[res.ScanID]
	if sc == nil || len(sc.Targets) != 1 || sc.Targets[0] != "app.example.com" {
		t.Fatalf("scan targets = %v, want only the asset's name", sc)
	}
	if len(deps.scanRepo.scans) != 1 || len(deps.runRepo.runs) != 1 || res.TargetCount != 1 {
		t.Fatalf("scans=%d runs=%d targets=%d, want 1 each", len(deps.scanRepo.scans), len(deps.runRepo.runs), res.TargetCount)
	}

	// Refused: no scope entry, marked not ours, outside the data scope, and
	// another organization's asset. Nothing more is created.
	for name, id := range map[string]shared.ID{
		"not covered by scope": outside,
		"excluded":             excluded,
		"outside data scope":   hidden,
		"another organization": foreign,
	} {
		if _, err := svc.QuickScan(context.Background(), quick(id.String())); err == nil {
			t.Fatalf("%s: the scan was accepted", name)
		} else if !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("%s: err = %v, want a refusal", name, err)
		}
		if len(deps.scanRepo.scans) != 1 || len(deps.runRepo.runs) != 1 {
			t.Fatalf("%s: a scan or run was created (scans=%d runs=%d)", name, len(deps.scanRepo.scans), len(deps.runRepo.runs))
		}
	}
}
