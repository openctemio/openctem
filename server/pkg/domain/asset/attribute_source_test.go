package asset

import (
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestResolve(t *testing.T) {
	now := time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	day := 24 * time.Hour
	ob := func(attr TrackedAttribute, kind SourceKind, name, value string, observed time.Time) AttributeObservation {
		return AttributeObservation{Attribute: attr, Kind: kind, Name: name, Value: value,
			ObservedAt: observed, IngestedAt: now, Confidence: 100}
	}
	def := DefaultReconciliationPolicy()

	tests := []struct {
		name         string
		attr         TrackedAttribute
		obs          []AttributeObservation
		policy       ReconciliationPolicy
		wantValue    string // "" with wantNone: no winner
		wantNone     bool
		wantLocked   bool
		wantConflict bool
		wantStatus   map[string]CandidateStatus // by source name
		current      string                     // the value the asset shows
	}{
		{
			name: "higher precedence wins over a more recent lower one",
			attr: AttrCriticality,
			obs: []AttributeObservation{
				ob(AttrCriticality, SourceKindImport, "csv", "low", ago(time.Hour)),
				ob(AttrCriticality, SourceKindIntegration, "cmdb", "high", ago(5*day)),
			},
			// different ranks disagreeing is precedence at work, not a conflict
			wantValue:  "high",
			wantStatus: map[string]CandidateStatus{"cmdb": CandidateWinner, "csv": CandidateOutranked},
		},
		{
			name: "same rank: the most recent observation wins, not the last ingested",
			attr: AttrOwnerRef,
			obs: []AttributeObservation{
				// ingested later but observed earlier (out of order)
				{Attribute: AttrOwnerRef, Kind: SourceKindIntegration, Name: "a", Value: "old@x.io",
					ObservedAt: ago(3 * day), IngestedAt: now, Confidence: 100},
				{Attribute: AttrOwnerRef, Kind: SourceKindIntegration, Name: "b", Value: "new@x.io",
					ObservedAt: ago(day), IngestedAt: ago(2 * time.Hour), Confidence: 100},
			},
			wantValue: "new@x.io", wantConflict: true,
		},
		{
			name: "same rank and time: confidence breaks the tie",
			attr: AttrDataClassification,
			obs: []AttributeObservation{
				{Attribute: AttrDataClassification, Kind: SourceKindImport, Name: "a", Value: "internal", ObservedAt: ago(day), IngestedAt: now, Confidence: 40},
				{Attribute: AttrDataClassification, Kind: SourceKindImport, Name: "b", Value: "restricted", ObservedAt: ago(day), IngestedAt: now, Confidence: 90},
			},
			wantValue: "restricted", wantConflict: true,
		},
		{
			name: "a manual lock wins over every source, however recent",
			attr: AttrExposure,
			obs: []AttributeObservation{
				ob(AttrExposure, SourceKindScan, "httpx", "public", ago(time.Minute)),
				ob(AttrExposure, SourceKindManual, "user-1", "private", ago(400*day)),
			},
			wantValue: "private", wantLocked: true,
		},
		{
			name:      "a lock never goes stale",
			attr:      AttrCriticality,
			obs:       []AttributeObservation{ob(AttrCriticality, SourceKindManual, "u", "critical", ago(1000*day))},
			wantValue: "critical", wantLocked: true,
		},
		{
			name:       "scanners are not trusted for criticality by default",
			attr:       AttrCriticality,
			obs:        []AttributeObservation{ob(AttrCriticality, SourceKindScan, "nuclei", "low", ago(time.Hour))},
			wantNone:   true,
			wantStatus: map[string]CandidateStatus{"nuclei": CandidateUntrusted},
		},
		{
			name: "an untrusted source does not count as a conflict",
			attr: AttrOwnerRef,
			obs: []AttributeObservation{
				ob(AttrOwnerRef, SourceKindScan, "evil", "attacker@x.io", ago(time.Minute)),
				ob(AttrOwnerRef, SourceKindImport, "csv", "owner@x.io", ago(10*day)),
			},
			wantValue: "owner@x.io",
		},
		{
			name: "a stale higher-rank source stops winning",
			attr: AttrCriticality,
			obs: []AttributeObservation{
				ob(AttrCriticality, SourceKindIntegration, "cmdb", "critical", ago(31*day)),
				ob(AttrCriticality, SourceKindImport, "csv", "medium", ago(2*day)),
			},
			wantValue:  "medium",
			wantStatus: map[string]CandidateStatus{"cmdb": CandidateStale, "csv": CandidateWinner},
		},
		{
			name:     "every source stale: no winner, the asset keeps its value",
			attr:     AttrCriticality,
			obs:      []AttributeObservation{ob(AttrCriticality, SourceKindIntegration, "cmdb", "critical", ago(60*day))},
			wantNone: true,
		},
		{
			name: "scan beats integration for exposure by default",
			attr: AttrExposure,
			obs: []AttributeObservation{
				ob(AttrExposure, SourceKindIntegration, "cloud", "private", ago(time.Hour)),
				ob(AttrExposure, SourceKindScan, "naabu", "public", ago(2*day)),
			},
			wantValue: "public",
		},
		{
			name: "tenant policy reorders and drops kinds",
			attr: AttrExposure,
			obs: []AttributeObservation{
				ob(AttrExposure, SourceKindIntegration, "cloud", "private", ago(time.Hour)),
				ob(AttrExposure, SourceKindScan, "naabu", "public", ago(2*day)),
			},
			policy:     ReconciliationPolicy{Default: []SourceRule{{Source: "integration", Trusted: true}}},
			wantValue:  "private",
			wantStatus: map[string]CandidateStatus{"naabu": CandidateUntrusted},
		},
		{
			name: "agreeing sources are not a conflict",
			attr: AttrExposure,
			obs: []AttributeObservation{
				ob(AttrExposure, SourceKindScan, "naabu", "public", ago(time.Hour)),
				ob(AttrExposure, SourceKindScan, "httpx", "public", ago(2*time.Hour)),
			},
			wantValue: "public",
		},
		{
			name:     "observations of other attributes are ignored",
			attr:     AttrCriticality,
			obs:      []AttributeObservation{ob(AttrExposure, SourceKindManual, "u", "public", ago(time.Hour))},
			wantNone: true,
		},
		{
			name: "a manual empty value (cleared) wins as a lock",
			attr: AttrOwnerRef,
			obs: []AttributeObservation{
				ob(AttrOwnerRef, SourceKindIntegration, "cmdb", "someone@x.io", ago(time.Hour)),
				ob(AttrOwnerRef, SourceKindManual, "u", "", ago(day)),
			},
			wantValue: "", wantLocked: true,
		},
		{
			name: "equal rank conflict: the value the asset shows keeps winning (no flapping)",
			attr: AttrDataClassification,
			obs: []AttributeObservation{
				ob(AttrDataClassification, SourceKindImport, "b", "restricted", ago(time.Hour)),
				ob(AttrDataClassification, SourceKindImport, "a", "internal", ago(2*time.Hour)),
			},
			current:   "internal",
			wantValue: "internal", wantConflict: true,
			wantStatus: map[string]CandidateStatus{"a": CandidateWinner, "b": CandidateOutranked},
		},
		{
			name: "equal rank conflict, nobody reports the shown value: the newest wins",
			attr: AttrDataClassification,
			obs: []AttributeObservation{
				ob(AttrDataClassification, SourceKindImport, "b", "restricted", ago(time.Hour)),
				ob(AttrDataClassification, SourceKindImport, "a", "internal", ago(2*time.Hour)),
			},
			current:   "public",
			wantValue: "restricted", wantConflict: true,
		},
		{
			name: "the shown value held only by a lower rank does not stick",
			attr: AttrExposure,
			obs: []AttributeObservation{
				ob(AttrExposure, SourceKindScan, "naabu", "public", ago(time.Hour)),
				ob(AttrExposure, SourceKindIntegration, "cloud", "private", ago(time.Minute)),
			},
			current:   "private",
			wantValue: "public",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.policy
			if p.Default == nil {
				p = def
			}
			res := ResolveFrom(tc.attr, tc.obs, p, now, tc.current)
			if tc.wantNone {
				if res.Winner != nil {
					t.Fatalf("want no winner, got %q from %s", res.Winner.Value, res.Winner.Name)
				}
			} else {
				if res.Winner == nil {
					t.Fatalf("want winner %q, got none", tc.wantValue)
				}
				if res.Winner.Value != tc.wantValue {
					t.Fatalf("winner = %q (%s), want %q", res.Winner.Value, res.Winner.Name, tc.wantValue)
				}
				if res.Candidates[0].Status != CandidateWinner {
					t.Fatalf("first candidate is %s, want the winner first", res.Candidates[0].Status)
				}
			}
			if res.Locked != tc.wantLocked {
				t.Errorf("locked = %v, want %v", res.Locked, tc.wantLocked)
			}
			if res.Conflict != tc.wantConflict {
				t.Errorf("conflict = %v, want %v", res.Conflict, tc.wantConflict)
			}
			for name, want := range tc.wantStatus {
				found := false
				for _, c := range res.Candidates {
					if c.Name == name {
						found = true
						if c.Status != want {
							t.Errorf("%s status = %s, want %s", name, c.Status, want)
						}
					}
				}
				if !found {
					t.Errorf("candidate %s missing", name)
				}
			}
		})
	}
}

func TestResolveIsDeterministic(t *testing.T) {
	now := time.Now()
	obs := []AttributeObservation{
		{Attribute: AttrExposure, Kind: SourceKindScan, Name: "b", Value: "public", ObservedAt: now, IngestedAt: now, Confidence: 50},
		{Attribute: AttrExposure, Kind: SourceKindScan, Name: "a", Value: "restricted", ObservedAt: now, IngestedAt: now, Confidence: 50},
	}
	first := Resolve(AttrExposure, obs, DefaultReconciliationPolicy(), now).Winner.Name
	obs[0], obs[1] = obs[1], obs[0]
	if second := Resolve(AttrExposure, obs, DefaultReconciliationPolicy(), now).Winner.Name; first != second {
		t.Fatalf("winner depends on input order: %s then %s", first, second)
	}
}

func TestNormalizeAttributeValue(t *testing.T) {
	cases := []struct {
		attr    TrackedAttribute
		in, out string
		bad     bool
	}{
		{AttrCriticality, "HIGH", "high", false},
		{AttrCriticality, "urgent", "", true},
		{AttrExposure, "public", "public", false},
		{AttrExposure, "everywhere", "", true},
		{AttrDataClassification, "Restricted", "restricted", false},
		{AttrDataClassification, "", "", false},
		{AttrDataClassification, "top", "", true},
		{AttrOwnerRef, "  a@b.io ", "a@b.io", false},
		{AttrOwnerRef, string(make([]byte, MaxOwnerRefLength+1)), "", true},
		{TrackedAttribute("name"), "x", "", true},
	}
	for _, c := range cases {
		got, err := NormalizeAttributeValue(c.attr, c.in)
		if c.bad {
			if !errors.Is(err, shared.ErrValidation) {
				t.Errorf("%s %q: want validation error, got %v", c.attr, c.in, err)
			}
			continue
		}
		if err != nil || got != c.out {
			t.Errorf("%s %q = %q, %v; want %q", c.attr, c.in, got, err, c.out)
		}
	}
}

func TestSetAttributeValueRoundTrip(t *testing.T) {
	a, err := NewAsset("db.example.com", AssetTypeHost, CriticalityMedium)
	if err != nil {
		t.Fatal(err)
	}
	for attr, v := range map[TrackedAttribute]string{
		AttrCriticality: "critical", AttrOwnerRef: "o@x.io", AttrExposure: "public", AttrDataClassification: "confidential",
	} {
		if err := a.SetAttributeValue(attr, v); err != nil {
			t.Fatalf("%s: %v", attr, err)
		}
		if got := a.AttributeValue(attr); got != v {
			t.Fatalf("%s = %q, want %q", attr, got, v)
		}
	}
}
