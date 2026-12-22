package asset

import (
	"fmt"
	"testing"
	"time"
)

// From most to least exposed; unknown is above restricted because an unknown
// exposure keeps an exploited finding urgent and a private one does not.
var exposureOrder = []string{"public", "unknown", "restricted", "private", "isolated"}

// Only a person and an inventory source lower the exposure an asset shows;
// a scan, an upload and a feed only raise it, whatever the organization's
// precedence says.
func TestExposureFloor_OnlyPeopleAndInventoryLower(t *testing.T) {
	now := time.Now()
	policies := map[string]ReconciliationPolicy{
		"default": DefaultReconciliationPolicy(),
		"everything trusted, scans first": {Default: []SourceRule{
			{Source: "scan", Trusted: true}, {Source: "import", Trusted: true},
			{Source: "feed", Trusted: true}, {Source: "integration", Trusted: true},
		}},
	}
	for pname, p := range policies {
		for _, kind := range AllSourceKinds() {
			for ci, current := range exposureOrder {
				for vi, value := range exposureOrder {
					t.Run(fmt.Sprintf("%s/%s/%s to %s", pname, kind, current, value), func(t *testing.T) {
						obs := []AttributeObservation{{Attribute: AttrExposure, Kind: kind, Name: "s", Value: value, ObservedAt: now, IngestedAt: now, Confidence: 100}}
						res := ResolveFrom(AttrExposure, obs, p, now, current)
						mayLower := kind == SourceKindManual || kind == SourceKindIntegration
						if vi > ci && !mayLower {
							if res.Winner != nil {
								t.Fatalf("a %s lowered the exposure from %s to %s", kind, current, res.Winner.Value)
							}
							if len(res.Candidates) != 1 || res.Candidates[0].Status != "cannot_lower" {
								t.Fatalf("the claim must be listed as cannot_lower: %+v", res.Candidates)
							}
							return
						}
						if res.Winner == nil || res.Winner.Value != value {
							t.Fatalf("winner %+v, want %s", res.Winner, value)
						}
					})
				}
			}
		}
	}
}

// A claim that may not lower does not hold the value down either: any source
// that states a higher exposure decides, and it is no conflict.
func TestExposureFloor_AScanDoesNotHoldTheValueDown(t *testing.T) {
	now := time.Now()
	ob := func(kind SourceKind, name, value string, age time.Duration) AttributeObservation {
		return AttributeObservation{Attribute: AttrExposure, Kind: kind, Name: name, Value: value, ObservedAt: now.Add(-age), IngestedAt: now, Confidence: 100}
	}
	for name, obs := range map[string][]AttributeObservation{
		"another scan reached it": {ob(SourceKindScan, "a", "private", time.Minute), ob(SourceKindScan, "b", "public", time.Hour)},
		"the inventory says public": {ob(SourceKindScan, "a", "private", time.Minute),
			ob(SourceKindIntegration, "cloud", "public", time.Hour)},
	} {
		t.Run(name, func(t *testing.T) {
			res := ResolveFrom(AttrExposure, obs, DefaultReconciliationPolicy(), now, "private")
			if res.Winner == nil || res.Winner.Value != "public" || res.Conflict {
				t.Fatalf("winner %+v conflict %v, want public without a conflict", res.Winner, res.Conflict)
			}
		})
	}
}

// Once the evidence of exposure is past its time limit, the claim still does
// not decide.
func TestExposureFloor_ExpiredEvidence(t *testing.T) {
	now := time.Now()
	obs := []AttributeObservation{
		{Attribute: AttrExposure, Kind: SourceKindScan, Name: "a", Value: "public", ObservedAt: now.Add(-90 * 24 * time.Hour)},
		{Attribute: AttrExposure, Kind: SourceKindScan, Name: "b", Value: "private", ObservedAt: now},
	}
	if res := ResolveFrom(AttrExposure, obs, DefaultReconciliationPolicy(), now, "public"); res.Winner != nil {
		t.Fatalf("winner %+v, want the shown value kept", res.Winner)
	}
}

// A source that may not lower never replaces its own evidence of exposure.
func TestExposureFloor_ClaimDoesNotReplaceOwnEvidence(t *testing.T) {
	t0 := time.Now().Add(-time.Hour)
	at := func(kind SourceKind, value string, when time.Time) AttributeObservation {
		return AttributeObservation{Attribute: AttrExposure, Kind: kind, Name: "s", Value: value, ObservedAt: when}
	}
	for _, tc := range []struct {
		kind       SourceKind
		stored, in string
		accepted   bool
	}{
		{SourceKindScan, "public", "private", false},
		{SourceKindImport, "public", "private", false},
		{SourceKindFeed, "public", "private", false},
		{SourceKindScan, "private", "public", true},
		{SourceKindIntegration, "public", "private", true},
		{SourceKindManual, "public", "private", true},
	} {
		stored := at(tc.kind, tc.stored, t0)
		if v := ClassifyObservation(&stored, at(tc.kind, tc.in, t0.Add(time.Minute)), ResightingRefreshInterval); v.Accepted() != tc.accepted {
			t.Errorf("%s %s to %s: %s, accepted %v, want %v", tc.kind, tc.stored, tc.in, v, v.Accepted(), tc.accepted)
		}
	}
}
