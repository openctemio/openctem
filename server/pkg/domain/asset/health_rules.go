package asset

// Inventory health rules (docs/architecture/inventory-health.md).
//
// configs/asset-types.yaml declares, per type, the details an asset should
// carry (recommended_fields) and the links it should have (expected_links).
// `make generate-asset-types` writes them into registry_generated.go as flat
// rules over the stored (type, sub_type) pair. They are server-side only: the
// served registry document does not carry them and they are not part of
// RegistryVersion.

// Recommended field names: the closed set a type may recommend. Each has a
// "missing" predicate in the health reconciler, and each can be filled in the
// product: the environment is not here because nothing sets it on an asset.
const (
	HealthFieldOwner              = "owner"
	HealthFieldCriticality        = "criticality"
	HealthFieldDataClassification = "data_classification"
)

// HealthFields lists every recommended field name (the generator's
// vocabulary; a test keeps the two equal).
func HealthFields() []string {
	return []string{HealthFieldOwner, HealthFieldCriticality, HealthFieldDataClassification}
}

// Directions of an expected link alternative, seen from the asset.
const (
	LinkDirectionIn  = "in"
	LinkDirectionOut = "out"
)

// HealthFieldRule says that assets of a stored pair should carry Field.
// SubType "" applies the rule to every sub-type of Type.
type HealthFieldRule struct {
	Type    AssetType
	SubType string
	Field   string
}

// HealthLinkRule is one alternative of an expected link: the asset of the
// pair has the link named Link when it takes part in Relationship, in
// Direction, with a peer of one of Peers (a peer SubType "" = any sub-type).
// A link is missing when none of its alternatives holds.
type HealthLinkRule struct {
	Type         AssetType
	SubType      string
	Link         string
	Relationship RelationshipType
	Direction    string
	Peers        []TypeRef
}

// HealthFieldRules returns the recommended field rules (shared; do not
// modify).
func HealthFieldRules() []HealthFieldRule { return registryHealthFields }

// HealthLinkRules returns the expected link alternatives (shared; do not
// modify).
func HealthLinkRules() []HealthLinkRule { return registryHealthLinks }

// RecommendedFieldsFor returns the fields an asset of the stored pair should
// carry: the type's own rules plus those of its sub-type, without repeats.
func RecommendedFieldsFor(t AssetType, subType string) []string {
	var out []string
	for _, r := range registryHealthFields {
		if r.Type != t || (r.SubType != "" && r.SubType != subType) {
			continue
		}
		dup := false
		for _, f := range out {
			dup = dup || f == r.Field
		}
		if !dup {
			out = append(out, r.Field)
		}
	}
	return out
}

// ExpectedLinksFor returns the names of the links an asset of the stored
// pair should have, without repeats.
func ExpectedLinksFor(t AssetType, subType string) []string {
	var out []string
	for _, r := range registryHealthLinks {
		if r.Type != t || (r.SubType != "" && r.SubType != subType) {
			continue
		}
		dup := false
		for _, l := range out {
			dup = dup || l == r.Link
		}
		if !dup {
			out = append(out, r.Link)
		}
	}
	return out
}
