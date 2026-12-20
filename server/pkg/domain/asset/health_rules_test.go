package asset

import (
	"slices"
	"testing"
)

func TestRecommendedFieldsFor(t *testing.T) {
	if got := RecommendedFieldsFor(AssetType("host"), "workstation"); !slices.Equal(got, []string{HealthFieldOwner, HealthFieldEnvironment, HealthFieldCriticality}) {
		t.Errorf("host/workstation = %v", got)
	}
	// A sub-type rule applies to that sub-type only.
	if got := RecommendedFieldsFor(AssetType("kubernetes"), "cluster"); !slices.Equal(got, []string{HealthFieldOwner, HealthFieldEnvironment}) {
		t.Errorf("kubernetes/cluster = %v", got)
	}
	if got := RecommendedFieldsFor(AssetType("kubernetes"), "workload"); len(got) != 0 {
		t.Errorf("kubernetes/workload = %v, want none", got)
	}
	if got := RecommendedFieldsFor(AssetType("unclassified"), ""); len(got) != 0 {
		t.Errorf("unclassified = %v, want none", got)
	}
}

func TestExpectedLinksFor(t *testing.T) {
	if got := ExpectedLinksFor(AssetType("service"), "open_port"); !slices.Equal(got, []string{"address"}) {
		t.Errorf("service/open_port = %v", got)
	}
	// Two alternatives of one link name the link once.
	if got := ExpectedLinksFor(AssetType("kubernetes"), "workload"); !slices.Equal(got, []string{"cluster"}) {
		t.Errorf("kubernetes/workload = %v", got)
	}
	if got := ExpectedLinksFor(AssetType("service"), "http"); len(got) != 0 {
		t.Errorf("service/http = %v, want none", got)
	}
}

// Every rule names a known field, a stored core type and a direction.
func TestHealthRules_AreWellFormed(t *testing.T) {
	for _, r := range HealthFieldRules() {
		if !slices.Contains(HealthFields(), r.Field) {
			t.Errorf("rule %+v: unknown field", r)
		}
		if d, ok := registryTypeIndex[r.Type]; !ok || d.AliasOf != nil {
			t.Errorf("rule %+v: not a stored core type", r)
		}
	}
	for _, r := range HealthLinkRules() {
		if r.Direction != LinkDirectionIn && r.Direction != LinkDirectionOut {
			t.Errorf("rule %+v: bad direction", r)
		}
		if d, ok := registryTypeIndex[r.Type]; !ok || d.AliasOf != nil {
			t.Errorf("rule %+v: not a stored core type", r)
		}
		if len(r.Peers) == 0 {
			t.Errorf("rule %+v: no peers", r)
		}
	}
}
