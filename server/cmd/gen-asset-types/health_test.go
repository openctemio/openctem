package main

import (
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
)

// withHealth adds health rules to the minimal registry's repository type.
func withHealth(rules string) string {
	return strings.Replace(minimal, "    identity_keys: [scm_repo_id, name]\n",
		"    identity_keys: [scm_repo_id, name]\n"+rules, 1)
}

const goodHealth = `    recommended_fields: [owner, criticality]
    expected_links:
      - name: parent
        sub_types: [image]
        any:
          - { relationship: contains, direction: in, peers: [repository] }
`

func TestResolveHealth(t *testing.T) {
	cfgText := withHealth(goodHealth)
	if err := resolveText(t, cfgText, minimalRel); err != nil {
		t.Fatalf("good health rules rejected: %v", err)
	}
	cases := []struct{ name, rules, want string }{
		{"unknown field", "    recommended_fields: [nickname]\n", "not one of"},
		{"field nobody can fill", "    recommended_fields: [environment]\n", "not one of"},
		{"repeated field", "    recommended_fields: [owner, owner]\n", "duplicate"},
		{"bad link name", strings.Replace(goodHealth, "name: parent", "name: Parent", 1), "snake_case"},
		{"no alternative", "    expected_links:\n      - { name: parent, sub_types: [image] }\n", "at least one alternative"},
		{"bad direction", strings.Replace(goodHealth, "direction: in", "direction: up", 1), "in or out"},
		{"wrong direction", strings.Replace(goodHealth, "direction: in", "direction: out", 1), "does not allow"},
		{"unknown relationship", strings.Replace(goodHealth, "relationship: contains", "relationship: runs_on", 1), "does not allow"},
		{"peer not allowed", strings.Replace(goodHealth, "peers: [repository]", "peers: [unclassified]", 1), "does not allow"},
		{"unknown peer", strings.Replace(goodHealth, "peers: [repository]", "peers: [nope]", 1), "neither an asset type"},
		{"unknown sub_type", strings.Replace(goodHealth, "sub_types: [image]", "sub_types: [mirror]", 1), "not in repository's sub_types"},
		{"link on the whole type not allowed", strings.Replace(goodHealth, "        sub_types: [image]\n", "", 1), "does not allow"},
		{"repeated link", goodHealth + "      - { name: parent, sub_types: [image], any: [{ relationship: contains, direction: in, peers: [repository] }] }\n", "duplicate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := resolveText(t, withHealth(tc.rules), minimalRel)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// Health rules are server-only: they never change the registry version, so
// a rule change needs no registry migration.
func TestResolveHealth_NotInTheVersion(t *testing.T) {
	m1 := resolveModel(t, minimal)
	m2 := resolveModel(t, withHealth(goodHealth))
	if m1.Version != m2.Version {
		t.Fatalf("version changed with health rules: %s -> %s", m1.Version, m2.Version)
	}
	if len(m2.HealthFields) != 2 || len(m2.HealthLinks) != 1 {
		t.Fatalf("rules = %+v %+v", m2.HealthFields, m2.HealthLinks)
	}
	l := m2.HealthLinks[0]
	if l.Pair != (typeRef{Type: "repository", SubType: "image"}) || l.Peers[0] != (typeRef{Type: "repository"}) {
		t.Fatalf("link = %+v", l)
	}
}

// The generator's field vocabulary is the domain's.
func TestHealthFields_MatchTheDomain(t *testing.T) {
	if !slices.Equal(healthFields, asset.HealthFields()) {
		t.Errorf("healthFields = %v, asset.HealthFields = %v", healthFields, asset.HealthFields())
	}
}

func resolveModel(t *testing.T, reg string) *model {
	t.Helper()
	var cfg config
	dec := yaml.NewDecoder(strings.NewReader(reg))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	var r relConfig
	if err := yaml.Unmarshal([]byte(minimalRel), &r); err != nil {
		t.Fatal(err)
	}
	m, err := resolve(&cfg, &r)
	if err != nil {
		t.Fatal(err)
	}
	return m
}
