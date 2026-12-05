package easm

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/attribution"
)

// An edge sensor's report never authorizes a scan (RFC-159): a name only
// the edge reported, outside every scope entry, stays a candidate and the
// active gate refuses it, by name and by asset.
func TestActiveGate_EdgeReportedNameIsNotScanAuthorized(t *testing.T) {
	d, err := attribution.Evaluate([]attribution.Rule{attribution.RuleEdgeReported})
	if err != nil {
		t.Fatal(err)
	}
	if d.State == attribution.StateConfirmed {
		t.Fatalf("edge_reported alone must never confirm, got %s (%d)", d.State, d.Confidence)
	}
	f := newGateFixture(t)
	g := NewActiveGate(f, f, f, f)
	g.SetManagedService(true)
	a := f.add(t, "edge-only.example.net", asset.AssetTypeSubdomain)
	f.record(a, d.State, false)

	got, err := g.BlockedTargets(context.Background(), f.tenant, []string{"edge-only.example.net", "https://edge-only.example.net/x"})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"edge-only.example.net", "https://edge-only.example.net/x"} {
		if _, refused := got[target]; !refused {
			t.Errorf("%s: an edge-only name was scan-authorized", target)
		}
	}
	byID, err := g.ActiveCheckBlocked(context.Background(), f.tenant, []string{a.ID().String()})
	if err != nil {
		t.Fatal(err)
	}
	if _, refused := byID[a.ID().String()]; !refused {
		t.Error("active checks on an edge-only asset were allowed")
	}
}

// edge_reported is medium: with any other medium or weak rule it still
// never confirms (only a strong rule does).
func TestEdgeReportedNeverConfirmsWithoutStrongRule(t *testing.T) {
	for _, extra := range []attribution.Rule{attribution.RuleAssertedRoot, attribution.RuleScanDiscovered, attribution.RuleCertificateSAN} {
		d, err := attribution.Evaluate([]attribution.Rule{attribution.RuleEdgeReported, extra})
		if err != nil {
			t.Fatal(err)
		}
		if d.State == attribution.StateConfirmed {
			t.Errorf("edge_reported + %s confirmed (%d)", extra, d.Confidence)
		}
	}
	w, c, err := attribution.Weight(attribution.RuleEdgeReported)
	if err != nil || w != 0.60 || c != attribution.ClassMedium {
		t.Errorf("edge_reported = %v %s %v, want 0.60 medium", w, c, err)
	}
}
