package main

// Inventory health rules (docs/architecture/inventory-health.md): the
// details an asset of a type should carry (recommended_fields) and the links
// it should have (expected_links). Declared in configs/asset-types.yaml next
// to the identity keys and generated into the Go registry as flat rules over
// the stored (type, sub_type) pair. The rules are read by the server only:
// they are not part of the served registry document, so they are left out of
// the registry version and changing them needs no migration.

import (
	"fmt"
	"slices"
	"strings"
)

// healthFields is the closed set of details a type may recommend. Each one
// has a "missing" predicate in pkg/domain/asset (HealthFields; a test keeps
// the two equal).
var healthFields = []string{"owner", "criticality", "environment", "data_classification"}

// expectedLinkCfg is one expected link as written in the YAML: a name (what
// the asset misses when no alternative holds), the sub-types of a core type
// it applies to (empty = the entry's own pair) and its alternatives.
type expectedLinkCfg struct {
	Name     string       `yaml:"name"`
	SubTypes []string     `yaml:"sub_types"`
	Any      []linkAltCfg `yaml:"any"`
}

// linkAltCfg is one way to satisfy an expected link: a relationship in one
// direction to a peer of one of the listed types.
type linkAltCfg struct {
	Relationship string   `yaml:"relationship"`
	Direction    string   `yaml:"direction"`
	Peers        []string `yaml:"peers"`
}

// healthFieldOut is one resolved recommended field.
type healthFieldOut struct {
	Pair  typeRef
	Field string
}

// healthLinkOut is one resolved alternative of an expected link.
type healthLinkOut struct {
	Pair         typeRef
	Link         string
	Relationship string
	Direction    string
	Peers        []typeRef
}

// resolveHealth validates every type's recommended fields and expected links
// and flattens them onto stored pairs. It runs after resolveRelationships:
// an alternative must be a relationship the registry allows for the pair, in
// that direction, with those peers.
func resolveHealth(m *model, cfg *config) error { //nolint:gocognit,gocyclo,cyclop // one linear validation pass
	fields := set(healthFields)
	pairOf := map[string]typeRef{} // registry type name -> stored pair
	subTypes := map[string][]string{}
	rels := map[string]typeRels{}
	for _, t := range m.Types {
		if t.AliasOf != nil {
			pairOf[t.Type] = *t.AliasOf
			continue
		}
		pairOf[t.Type] = typeRef{Type: t.Type}
		subTypes[t.Type] = t.SubTypes
		rels[t.Type] = t.Relationships
	}
	peerOf := func(name string) (typeRef, bool) {
		if p, ok := pairOf[name]; ok {
			return p, true
		}
		for _, v := range m.VirtualTypes {
			if v.Name == name && !v.Unmodelled {
				return typeRef{Type: v.Type, SubType: v.SubType}, true
			}
		}
		return typeRef{}, false
	}
	// allowed reports whether the registry lets pair take part in rel, in
	// direction dir, with peer.
	allowed := func(pair typeRef, rel, dir string, peer typeRef) bool {
		rules := rels[pair.Type].In
		if dir == "out" {
			rules = rels[pair.Type].Out
		}
		for _, r := range rules {
			if r.Relationship != rel || (r.SubType != "" && r.SubType != pair.SubType) {
				continue
			}
			for _, p := range r.Peers {
				if p.Type == peer.Type && (p.SubType == "" || p.SubType == peer.SubType) {
					return true
				}
			}
		}
		return false
	}

	for _, t := range cfg.Types {
		where := "type " + t.Type
		own := pairOf[t.Type]
		if t.AliasOf != nil && own.SubType == "" && (len(t.RecommendedFields) > 0 || len(t.ExpectedLinks) > 0) {
			return fmt.Errorf("%s: an alias without a sub_type cannot carry health rules; put them on %s", where, own.Type)
		}
		if err := dup(where+" recommended_fields", t.RecommendedFields); err != nil {
			return err
		}
		for _, f := range t.RecommendedFields {
			if !fields[f] {
				return fmt.Errorf("%s: recommended field %q is not one of %s", where, f, strings.Join(healthFields, ", "))
			}
			m.HealthFields = append(m.HealthFields, healthFieldOut{Pair: own, Field: f})
		}
		names := make([]string, 0, len(t.ExpectedLinks))
		for _, l := range t.ExpectedLinks {
			lw := where + " expected link " + l.Name
			if !identRe.MatchString(l.Name) {
				return fmt.Errorf("%s: name must be lower snake_case", lw)
			}
			names = append(names, l.Name)
			if len(l.Any) == 0 {
				return fmt.Errorf("%s: needs at least one alternative under any", lw)
			}
			pairs := []typeRef{own}
			if len(l.SubTypes) > 0 {
				if t.AliasOf != nil {
					return fmt.Errorf("%s: sub_types is for a core type; an alias already names its sub-type", lw)
				}
				if err := dup(lw+" sub_types", l.SubTypes); err != nil {
					return err
				}
				pairs = pairs[:0]
				for _, s := range l.SubTypes {
					if !slices.Contains(subTypes[own.Type], s) {
						return fmt.Errorf("%s: sub_type %q is not in %s's sub_types", lw, s, own.Type)
					}
					pairs = append(pairs, typeRef{Type: own.Type, SubType: s})
				}
			}
			for _, alt := range l.Any {
				aw := fmt.Sprintf("%s: %s %s", lw, alt.Direction, alt.Relationship)
				if alt.Direction != "in" && alt.Direction != "out" {
					return fmt.Errorf("%s: direction must be in or out", aw)
				}
				if len(alt.Peers) == 0 {
					return fmt.Errorf("%s: needs peers", aw)
				}
				if err := dup(aw+" peers", alt.Peers); err != nil {
					return err
				}
				peers := make([]typeRef, 0, len(alt.Peers))
				for _, name := range alt.Peers {
					p, ok := peerOf(name)
					if !ok {
						return fmt.Errorf("%s: peer %q is neither an asset type nor a virtual_types entry", aw, name)
					}
					for _, pair := range pairs {
						if !allowed(pair, alt.Relationship, alt.Direction, p) {
							return fmt.Errorf("%s: configs/relationship-types.yaml does not allow %s with peer %q for %s",
								aw, alt.Relationship, name, pairLabel(pair))
						}
					}
					peers = append(peers, p)
				}
				for _, pair := range pairs {
					m.HealthLinks = append(m.HealthLinks, healthLinkOut{Pair: pair, Link: l.Name,
						Relationship: alt.Relationship, Direction: alt.Direction, Peers: peers})
				}
			}
		}
		if err := dup(where+" expected_links", names); err != nil {
			return err
		}
	}
	return nil
}

// pairLabel names a stored pair in an error.
func pairLabel(p typeRef) string {
	if p.SubType == "" {
		return p.Type
	}
	return p.Type + "/" + p.SubType
}

// renderGoHealth writes the health rules of the Go registry.
func renderGoHealth(w func(string, ...any), m *model) {
	w("// registryHealthFields are the recommended fields per stored pair\n")
	w("// (sub_type \"\" = every sub-type of the type).\n")
	w("var registryHealthFields = []HealthFieldRule{\n")
	for _, f := range m.HealthFields {
		w("{Type: %q, SubType: %q, Field: %q},\n", f.Pair.Type, f.Pair.SubType, f.Field)
	}
	w("}\n\n")
	w("// registryHealthLinks are the alternatives of the expected links per\n")
	w("// stored pair: a link is missing when none of its alternatives holds.\n")
	w("var registryHealthLinks = []HealthLinkRule{\n")
	for _, l := range m.HealthLinks {
		peers := make([]string, len(l.Peers))
		for i, p := range l.Peers {
			peers[i] = "{Type: " + fmt.Sprintf("%q", p.Type) + ", SubType: " + fmt.Sprintf("%q", p.SubType) + "}"
		}
		w("{Type: %q, SubType: %q, Link: %q, Relationship: %q, Direction: %q, Peers: []TypeRef{%s}},\n",
			l.Pair.Type, l.Pair.SubType, l.Link, l.Relationship, l.Direction, strings.Join(peers, ", "))
	}
	w("}\n\n")
}
