package ticketroute

import (
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func ptr[T any](v T) *T { return &v }

func dest(project string) Destination {
	id := shared.NewID()
	return Destination{IntegrationID: &id, ProjectKey: project}
}

func route(name string, c Conditions, project string) Route {
	return Route{ID: shared.NewID(), Name: name, Enabled: true, Kind: KindFinding, Mode: ModeSuggest, Conditions: c, Destination: dest(project)}
}

func TestConditionsMatch(t *testing.T) {
	group := shared.NewID().String()
	owner := shared.NewID().String()
	subj := Subject{
		Severity: "high", PriorityClass: "P1", KEV: true, Source: "sast", FindingType: "vulnerability",
		Tool: "Semgrep", CWE: []string{"CWE-79"}, Tags: []string{"PCI", "web"},
		Asset: AssetFacts{ID: "a1", Scope: "external", Criticality: "critical", Type: "repository", GroupIDs: []string{group}, OwnerIDs: []string{owner}},
	}
	cases := []struct {
		name string
		c    Conditions
		want bool
	}{
		{"empty matches all", Conditions{}, true},
		{"severity in", Conditions{Severity: []string{"critical", "high"}}, true},
		{"severity out", Conditions{Severity: []string{"critical"}}, false},
		{"priority", Conditions{PriorityClass: []string{"P1"}}, true},
		{"kev true", Conditions{KEV: ptr(true)}, true},
		{"kev false", Conditions{KEV: ptr(false)}, false},
		{"source", Conditions{Source: []string{"sast", "sca", "secret"}}, true},
		{"source out", Conditions{Source: []string{"easm"}}, false},
		{"type", Conditions{FindingType: []string{"vulnerability"}}, true},
		{"tool case-insensitive", Conditions{Tool: []string{"semgrep"}}, true},
		{"cwe", Conditions{CWE: []string{"CWE-89", "CWE-79"}}, true},
		{"cwe out", Conditions{CWE: []string{"CWE-89"}}, false},
		{"tag overlap case-insensitive", Conditions{Tag: []string{"pci"}}, true},
		{"tag out", Conditions{Tag: []string{"hipaa"}}, false},
		{"asset scope", Conditions{AssetScope: []string{"external"}}, true},
		{"asset criticality out", Conditions{AssetCriticality: []string{"low"}}, false},
		{"asset type", Conditions{AssetType: []string{"repository"}}, true},
		{"asset id", Conditions{AssetID: []string{"a1"}}, true},
		{"asset group", Conditions{AssetGroupID: []string{group}}, true},
		{"asset group out", Conditions{AssetGroupID: []string{shared.NewID().String()}}, false},
		{"owner team", Conditions{OwnerGroupID: []string{owner}}, true},
		{"and across fields", Conditions{Severity: []string{"high"}, Source: []string{"easm"}}, false},
		{"and across fields pass", Conditions{Severity: []string{"high"}, Source: []string{"sast"}, Tag: []string{"web"}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.c.Matches(subj); got != tc.want {
				t.Fatalf("Matches = %v, want %v", got, tc.want)
			}
		})
	}
}

// A finding without an asset never matches an asset condition: a route
// keyed on a sensitive asset group cannot be reached by accident, and is
// not skipped either (the next routes still apply).
func TestAssetConditionWithoutAsset(t *testing.T) {
	c := Conditions{AssetGroupID: []string{shared.NewID().String()}}
	if c.Matches(Subject{Severity: "high"}) {
		t.Fatal("asset condition matched a finding without an asset")
	}
}

func TestSetMatchFirstWinsSkipsDisabledAndOtherKinds(t *testing.T) {
	disabled := route("off", Conditions{}, "OFF")
	disabled.Enabled = false
	other := route("epic", Conditions{}, "EPIC")
	other.Kind = "epic"
	pci := route("pci", Conditions{Tag: []string{"pci"}}, "PCI")
	all := route("all", Conditions{}, "SEC")
	s := Set{Routes: []Route{disabled, other, pci, all}}

	r, i, ok := s.Match(KindFinding, Subject{Tags: []string{"pci"}})
	if !ok || r.Name != "pci" || i != 2 {
		t.Fatalf("got %q at %d ok=%v, want pci at 2", r.Name, i, ok)
	}
	r, _, ok = s.Match(KindFinding, Subject{})
	if !ok || r.Name != "all" {
		t.Fatalf("got %q, want the catch-all", r.Name)
	}
	if _, _, ok := (Set{}).Match(KindFinding, Subject{}); ok {
		t.Fatal("empty set matched")
	}
}

func TestNeedsAsset(t *testing.T) {
	s := Set{Routes: []Route{route("sev", Conditions{Severity: []string{"high"}}, "A")}}
	if s.NeedsAsset(KindFinding) {
		t.Fatal("no asset condition, NeedsAsset true")
	}
	s.Routes = append(s.Routes, route("grp", Conditions{AssetGroupID: []string{shared.NewID().String()}}, "B"))
	if !s.NeedsAsset(KindFinding) {
		t.Fatal("asset condition, NeedsAsset false")
	}
}

func TestNormalizeAll(t *testing.T) {
	r := route("  PCI scope ", Conditions{
		Severity: []string{" HIGH ", "high", ""}, CWE: []string{"cwe-79"}, PriorityClass: []string{"p1"},
	}, " pci ")
	r.Kind, r.Mode = " Finding ", "SUGGEST"
	dup := r
	out, err := NormalizeAll([]Route{r, dup})
	if err != nil {
		t.Fatal(err)
	}
	got := out[0]
	if got.Name != "PCI scope" || got.Destination.ProjectKey != "PCI" || got.Kind != KindFinding || got.Mode != ModeSuggest {
		t.Fatalf("not normalized: %+v", got)
	}
	if len(got.Conditions.Severity) != 1 || got.Conditions.Severity[0] != "high" || got.Conditions.CWE[0] != "CWE-79" || got.Conditions.PriorityClass[0] != "P1" {
		t.Fatalf("conditions not normalized: %+v", got.Conditions)
	}
	if out[0].ID == out[1].ID {
		t.Fatal("duplicate route id kept")
	}
}

func TestNeverRouteDropsDestination(t *testing.T) {
	r := Route{Name: "noise", Enabled: true, Kind: KindFinding, Mode: ModeNever, Destination: dest("SEC")}
	out, err := NormalizeAll([]Route{r})
	if err != nil {
		t.Fatal(err)
	}
	if out[0].Destination.IntegrationID != nil || out[0].Destination.ProjectKey != "" {
		t.Fatalf("never route kept a destination: %+v", out[0].Destination)
	}
}

func TestValidateRefusals(t *testing.T) {
	long := strings.Repeat("x", MaxValueLength+1)
	many := make([]string, MaxValuesPerField+1)
	for i := range many {
		many[i] = "t" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	cases := map[string]Route{
		"no name":              {Kind: KindFinding, Mode: ModeSuggest, Destination: dest("SEC")},
		"bad kind":             {Name: "x", Kind: "task", Mode: ModeSuggest, Destination: dest("SEC")},
		"auto not yet":         {Name: "x", Kind: KindFinding, Mode: "auto", Destination: dest("SEC")},
		"no integration":       {Name: "x", Kind: KindFinding, Mode: ModeSuggest, Destination: Destination{ProjectKey: "SEC"}},
		"bad project":          {Name: "x", Kind: KindFinding, Mode: ModeSuggest, Destination: dest("9SEC")},
		"never restrict":       {Name: "x", Kind: KindFinding, Mode: ModeNever, Restrict: true},
		"bad severity":         {Name: "x", Kind: KindFinding, Mode: ModeSuggest, Destination: dest("SEC"), Conditions: Conditions{Severity: []string{"urgent"}}},
		"bad source":           {Name: "x", Kind: KindFinding, Mode: ModeSuggest, Destination: dest("SEC"), Conditions: Conditions{Source: []string{"nope"}}},
		"type id without name": {Name: "x", Kind: KindFinding, Mode: ModeSuggest, Destination: Destination{IntegrationID: dest("SEC").IntegrationID, ProjectKey: "SEC", IssueTypeID: "10042"}},
		"bad type id":          {Name: "x", Kind: KindFinding, Mode: ModeSuggest, Destination: Destination{IntegrationID: dest("SEC").IntegrationID, ProjectKey: "SEC", IssueType: "Bug", IssueTypeID: "abc"}},
		"bad cwe":              {Name: "x", Kind: KindFinding, Mode: ModeSuggest, Destination: dest("SEC"), Conditions: Conditions{CWE: []string{"79"}}},
		"bad group id":         {Name: "x", Kind: KindFinding, Mode: ModeSuggest, Destination: dest("SEC"), Conditions: Conditions{AssetGroupID: []string{"payments"}}},
		"bad asset scope":      {Name: "x", Kind: KindFinding, Mode: ModeSuggest, Destination: dest("SEC"), Conditions: Conditions{AssetScope: []string{"moon"}}},
		"long value":           {Name: "x", Kind: KindFinding, Mode: ModeSuggest, Destination: dest("SEC"), Conditions: Conditions{Tag: []string{long}}},
		"too many values":      {Name: "x", Kind: KindFinding, Mode: ModeSuggest, Destination: dest("SEC"), Conditions: Conditions{Tag: many}},
	}
	for name, r := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := NormalizeAll([]Route{r})
			if !errors.Is(err, shared.ErrValidation) {
				t.Fatalf("err = %v, want validation", err)
			}
		})
	}
	if _, err := NormalizeAll(make([]Route, MaxRoutes+1)); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("too many routes: err = %v", err)
	}
}

func TestRefusalErrors(t *testing.T) {
	for _, err := range []error{ErrRouteNever, ErrRouteRestricted, ErrDestinationRemoved} {
		if !IsRefusal(err) || !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("%v: not a validation refusal", err)
		}
	}
	if !errors.Is(ErrRevisionConflict, shared.ErrConflict) {
		t.Fatal("revision conflict is not a conflict")
	}
}
