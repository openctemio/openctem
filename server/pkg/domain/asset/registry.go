package asset

import "strings"

// The asset type registry (RFC-042 §6.3, docs/rfcs/RFC-042-asset-inventory-v2.md).
//
// Every asset type is declared once, in server/configs/asset-types.yaml. The
// data lives in registry_generated.go (`make generate-asset-types`); this
// file holds the shapes and the lookups. A type belongs to exactly one
// class, and a class to exactly one lens (the `other` class has none).
// GET /api/v1/asset-types serves RegistryDocument(); the assets table keeps
// asset_class and asset_lens in step through a trigger seeded from the same
// YAML.

// Class is the abstract kind of an asset, one level
// above AssetType.
type Class string

// Lens is a fixed group of classes, shown as an inventory tab.
type Lens string

// Category is the legacy derived grouping returned as `category` on asset
// responses. New code uses Class and Lens. It is not stored.
type Category string

// AttributeKind is the type of a per-type attribute.
type AttributeKind string

// Attribute kinds.
const (
	AttributeString AttributeKind = "string"
	AttributeInt    AttributeKind = "int"
	AttributeNumber AttributeKind = "number"
	AttributeBool   AttributeKind = "bool"
	AttributeTime   AttributeKind = "time"
	AttributeEnum   AttributeKind = "enum"
	AttributeList   AttributeKind = "list"
	AttributeObject AttributeKind = "object"
)

// LensDefinition describes one lens.
type LensDefinition struct {
	ID             Lens    `json:"id"`
	Label          string  `json:"label"`
	Description    string  `json:"description"`
	Row            string  `json:"row"`
	DefaultGroupBy string  `json:"default_group_by"`
	Classes        []Class `json:"classes"`
}

// ClassDefinition describes one class. Lens is empty for ClassOther.
type ClassDefinition struct {
	ID    Class       `json:"id"`
	Label string      `json:"label"`
	Lens  Lens        `json:"lens,omitempty"`
	Types []AssetType `json:"types"`
}

// AttributeDefinition is one typed attribute of a type, stored in
// assets.properties. Facet and Group mark the attributes exposed as facets
// and group-by fields (`<type>.<name>` in OQL).
type AttributeDefinition struct {
	Name   string        `json:"name"`
	Kind   AttributeKind `json:"type"`
	Values []string      `json:"values,omitempty"`
	Facet  bool          `json:"facet"`
	Group  bool          `json:"group"`
	// Derived: the platform sets the key (service_kind); no form edits
	// it and a client value is refused.
	Derived bool `json:"derived,omitempty"`
}

// TypeRef names a stored (type, sub_type) pair. SubType is empty when any
// sub-type matches.
type TypeRef struct {
	Type    AssetType `json:"type"`
	SubType string    `json:"sub_type,omitempty"`
}

// RelationshipRule lists the peer types one relationship type allows for a
// type, in one direction.
type RelationshipRule struct {
	Relationship RelationshipType `json:"relationship"`
	// SubType restricts the rule to the type's assets of one sub-type
	// ("" = any sub-type).
	SubType string    `json:"sub_type,omitempty"`
	Peers   []TypeRef `json:"peers"`
}

// TypeRelationships are the relationships a type may take part in, resolved
// from configs/relationship-types.yaml: Out as the source, In as the target.
type TypeRelationships struct {
	Out []RelationshipRule `json:"out"`
	In  []RelationshipRule `json:"in"`
}

// TypeDefinition is one registry entry.
type TypeDefinition struct {
	Type           AssetType             `json:"type"`
	Label          string                `json:"label"`
	Plural         string                `json:"plural"`
	Icon           string                `json:"icon"`
	Class          Class                 `json:"class"`
	Lens           Lens                  `json:"lens,omitempty"`
	AliasOf        *TypeRef              `json:"alias_of,omitempty"`
	SubTypes       []string              `json:"sub_types"`
	LegacyCategory Category              `json:"legacy_category"`
	Storage        string                `json:"storage"`
	IdentityKeys   []string              `json:"identity_keys"`
	Attributes     []AttributeDefinition `json:"attributes"`
	Facets         []string              `json:"facets"`
	GroupBy        []string              `json:"group_by"`
	Columns        []string              `json:"columns"`
	Card           string                `json:"card"`
	Sections       []string              `json:"sections"`
	Relationships  TypeRelationships     `json:"relationships"`
	// ScannableBy lists the tool target types (supported_targets) that can
	// scan the type.
	ScannableBy []string `json:"scannable_by"`
	// ExposureDefault is the exposure the type has by nature ("" = none).
	ExposureDefault string `json:"exposure_default,omitempty"`
	// Coverage lists the capabilities an asset of the type needs and how
	// often. An alias has its own list or none.
	Coverage []CoverageRule `json:"coverage,omitempty"`
}

// CoverageRule is one capability an asset of a type needs.
type CoverageRule struct {
	// Capability is the stage catalog key ("probe.http") or a platform
	// check ("dns.dangling").
	Capability string `json:"capability"`
	// EverySeconds is how often it is due again after a success.
	EverySeconds int `json:"every_seconds"`
	// Requires are predicates over stored facts that must hold for the
	// rule to apply: "resolves" (the name has an address), "web_port" (an
	// open port in the web port set), "web_port_or_unscanned" (a web port
	// or web origin was seen on the name, or no port scan has finished on
	// it or its addresses yet), "scope_entry" (an active scope entry
	// with discovery on covers the asset), "no_named_twin" (a web service reached by IP is not also
	// served, same address and port, by a service reached by a host name),
	// "origin_scope_entry" (an active scope entry names the web service's
	// host: a domain entry for a host name, an exact address entry for an
	// address), "inventory_changed" (the web service has endpoints first
	// seen since the capability last succeeded on it), "edge_clear" (the
	// last probe of the web service was not challenged or blocked by an edge
	// protection).
	Requires []string `json:"requires,omitempty"`
	// Expects names the type a successful run must produce for the asset
	// ("" = no output is expected): the output check of the coverage gap
	// detector.
	Expects string `json:"expects,omitempty"`
}

// SectionDefinition is one detail section from the closed set the web
// implements.
type SectionDefinition struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// PropertyFormat says how a property value is shown beyond its attribute
// type ("" = by the value's own shape).
type PropertyFormat string

// Property formats.
const (
	// PropertyFormatIP: each value is an IP address (links to the IP asset).
	PropertyFormatIP PropertyFormat = "ip"
	// PropertyFormatURL: an http(s) link.
	PropertyFormatURL PropertyFormat = "url"
	// PropertyFormatCode: an identifier, shown monospace.
	PropertyFormatCode PropertyFormat = "code"
	// PropertyFormatExpiry: a timestamp after which the asset is no longer
	// valid (a certificate's not_after, a domain's expires_at).
	PropertyFormatExpiry PropertyFormat = "expiry"
)

// PropertyDefinition is one key of the property schema (RFC-042 §6.3.9):
// its labels, display format, the synonym keys that fold into it and, when
// set, the only classes whose assets may hold it.
type PropertyDefinition struct {
	Key      string         `json:"key"`
	Label    string         `json:"label"`
	LabelVI  string         `json:"label_vi"`
	Format   PropertyFormat `json:"format,omitempty"`
	Synonyms []string       `json:"synonyms,omitempty"`
	Classes  []Class        `json:"classes,omitempty"`
	// List: the key holds an array on every type; synonyms merge into it.
	// Otherwise the key holds one value and a synonym's value moves to it.
	List bool `json:"list,omitempty"`
}

// Registry is the whole registry, as served by GET /api/v1/asset-types.
type Registry struct {
	Version    string              `json:"version"`
	Lenses     []LensDefinition    `json:"lenses"`
	Classes    []ClassDefinition   `json:"classes"`
	Types      []TypeDefinition    `json:"types"`
	Sections   []SectionDefinition `json:"sections"`
	Cards      []string            `json:"cards"`
	CoreFields []string            `json:"core_fields"`
	// Properties is the property dictionary, CommonProperties the keys
	// every type may hold besides its attributes.
	Properties       []PropertyDefinition `json:"properties"`
	CommonProperties []string             `json:"common_properties"`
	// Service kinds (servicekind.go).
	ServiceCategories []ServiceCategoryDefinition `json:"service_categories"`
	KindSources       []KindSourceDefinition      `json:"kind_sources"`
	ServiceKinds      []ServiceKindDefinition     `json:"service_kinds"`
}

type legacyCategoryDefinition struct {
	ID    Category
	Label string
}

var (
	registryTypeIndex  = indexRegistryTypes()
	registryClassIndex = indexRegistryClasses()
	registryAliasIndex = indexRegistryAliases()
)

func indexRegistryTypes() map[AssetType]*TypeDefinition {
	m := make(map[AssetType]*TypeDefinition, len(registryTypes))
	for i := range registryTypes {
		m[registryTypes[i].Type] = &registryTypes[i]
	}
	return m
}

func indexRegistryClasses() map[Class]*ClassDefinition {
	m := make(map[Class]*ClassDefinition, len(registryClasses))
	for i := range registryClasses {
		m[registryClasses[i].ID] = &registryClasses[i]
	}
	return m
}

// indexRegistryAliases maps a stored (core type, sub_type) pair to the alias
// type it came from, e.g. (host, serverless) to serverless.
func indexRegistryAliases() map[TypeRef]*TypeDefinition {
	m := make(map[TypeRef]*TypeDefinition)
	for i := range registryTypes {
		if a := registryTypes[i].AliasOf; a != nil {
			m[*a] = &registryTypes[i]
		}
	}
	return m
}

// RegistryDocument returns the registry. Callers must not modify it.
func RegistryDocument() Registry {
	return Registry{
		Version:    RegistryVersion,
		Lenses:     registryLenses,
		Classes:    registryClasses,
		Types:      registryTypes,
		Sections:   registrySections,
		Cards:      registryCards,
		CoreFields: registryCoreFields,

		Properties:       registryProperties,
		CommonProperties: registryCommonProperties,

		ServiceCategories: registryServiceCategories,
		KindSources:       registryKindSources,
		ServiceKinds:      registryServiceKinds,
	}
}

// LookupType returns the registry entry for t.
func LookupType(t AssetType) (TypeDefinition, bool) {
	d, ok := registryTypeIndex[t]
	if !ok {
		return TypeDefinition{}, false
	}
	return *d, true
}

// ClassOf returns the class of a stored asset. An alias keeps its own
// class: (host, serverless) is ClassFunction, not ClassHost. Unknown types
// are ClassOther. The database trigger on assets applies the same rule.
func ClassOf(t AssetType, subType string) Class {
	if subType != "" {
		if d, ok := registryAliasIndex[TypeRef{Type: t, SubType: subType}]; ok {
			return d.Class
		}
	}
	if d, ok := registryTypeIndex[t]; ok {
		return d.Class
	}
	return ClassOther
}

// LensOf returns the lens of a stored asset, or "" for ClassOther.
func LensOf(t AssetType, subType string) Lens {
	return LensForClass(ClassOf(t, subType))
}

// LensForClass returns the lens a class belongs to, or "" when it has none.
func LensForClass(c Class) Lens {
	if d, ok := registryClassIndex[c]; ok {
		return d.Lens
	}
	return ""
}

// AllClasses returns every class in display order.
func AllClasses() []Class {
	out := make([]Class, len(registryClasses))
	for i, c := range registryClasses {
		out[i] = c.ID
	}
	return out
}

// IsLens reports whether s is a lens of the registry.
func IsLens(s string) bool {
	for _, l := range registryLenses {
		if string(l.ID) == s {
			return true
		}
	}
	return false
}

// AllLenses returns every lens in display order.
func AllLenses() []Lens {
	out := make([]Lens, len(registryLenses))
	for i, l := range registryLenses {
		out[i] = l.ID
	}
	return out
}

// CategoryForType returns the legacy category of an asset type, or
// CategoryOther for unknown types.
func CategoryForType(t AssetType) Category {
	if d, ok := registryTypeIndex[t]; ok {
		return d.LegacyCategory
	}
	// A legacy type input (web_application) has the category of the pair it
	// is stored as.
	if a, ok := TypeAliases[t]; ok {
		if d, ok := registryAliasIndex[TypeRef{Type: a.CoreType, SubType: a.SubType}]; ok {
			return d.LegacyCategory
		}
		if d, ok := registryTypeIndex[a.CoreType]; ok {
			return d.LegacyCategory
		}
	}
	return CategoryOther
}

// AllCategories returns every legacy category in display order.
func AllCategories() []Category {
	out := make([]Category, len(registryLegacyCategories))
	for i, c := range registryLegacyCategories {
		out[i] = c.ID
	}
	return out
}

// Label returns the human-readable label of a legacy category.
func (c Category) Label() string {
	for _, d := range registryLegacyCategories {
		if d.ID == c {
			return d.Label
		}
	}
	return "Other"
}

// TypesInCategory returns the asset types of a legacy category, in registry
// order.
func TypesInCategory(c Category) []AssetType {
	var types []AssetType
	for _, d := range registryTypes {
		if d.LegacyCategory == c {
			types = append(types, d.Type)
		}
	}
	return types
}

// TypeInput is what an accepted input is stored as (RFC-042 §6.3.8): a core
// type, a sub-type from its closed list ("" for none), a provider and
// attribute values. Provider and Attributes apply only where the asset has
// no value yet.
type TypeInput struct {
	Type       AssetType
	SubType    string
	Provider   Provider
	Attributes map[string]string
}

// properTypeWords keep their capital inside a sentence.
// properNounKubernetes is a proper name in type labels.
const properNounKubernetes = "Kubernetes"

var properTypeWords = map[string]bool{properNounKubernetes: true}

// TypeWords is an asset type as it reads inside an English sentence: the
// registry label in lower case, acronyms and proper names kept ("IP address",
// "HTTP service", "Kubernetes cluster"). An unknown type reads as its words.
func TypeWords(t AssetType) string {
	d, ok := LookupType(t)
	if !ok || d.Label == "" {
		return strings.Join(strings.Fields(strings.ReplaceAll(string(t), "_", " ")), " ")
	}
	words := strings.Fields(d.Label)
	for i, w := range words {
		if properTypeWords[w] || strings.ToUpper(w) == w {
			continue
		}
		words[i] = strings.ToLower(w)
	}
	return strings.Join(words, " ")
}
