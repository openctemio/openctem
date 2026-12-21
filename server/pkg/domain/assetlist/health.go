package assetlist

// Inventory health (docs/architecture/inventory-health.md): the SQL that
// decides which recommended fields and expected links an asset misses, built
// once from the registry's health rules. The health reconciler stores the
// result per asset in asset_health_facts; the list filter `health` reads the
// stored facts as its candidate set and re-checks the asset's current state,
// so a fixed asset leaves the list at once and a new gap shows at the next
// refresh.

import (
	"fmt"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
)

// Values of the list's `health` filter.
const (
	HealthMissingDetails = "missing_details"
	HealthMissingLink    = "missing_link"
)

// sqlLit quotes a registry value as a SQL literal. The values come from the
// committed registry (lower snake_case identifiers), never from a request.
func sqlLit(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// fieldMissingSQL is the "missing" test of one recommended field on the
// asset row alias a. The owner test matches has_owner: a user or group owner
// of the asset's own tenant.
func fieldMissingSQL(a, field string) string {
	switch field {
	case asset.HealthFieldOwner:
		return fmt.Sprintf(`NOT EXISTS (SELECT 1 FROM asset_owners hao WHERE hao.asset_id = %[1]s.id
			AND (hao.group_id IS NULL OR hao.group_id IN (SELECT id FROM groups WHERE tenant_id = %[1]s.tenant_id))
			AND (hao.user_id IS NULL OR hao.user_id IN (SELECT user_id FROM tenant_members WHERE tenant_id = %[1]s.tenant_id)))`, a)
	case asset.HealthFieldCriticality:
		return a + ".criticality = 'none'"
	case asset.HealthFieldEnvironment:
		return a + ".environment IS NULL"
	case asset.HealthFieldDataClassification:
		return a + ".data_classification IS NULL"
	}
	// The generator refuses any other field; a test proves every field has a
	// test. Never matching keeps an unknown field from flagging every asset.
	return "FALSE"
}

// pairSQL is "the asset row a is of the stored pair".
func pairSQL(a string, t asset.AssetType, subType string) string {
	s := a + ".asset_type = " + sqlLit(string(t))
	if subType != "" {
		s += " AND " + a + ".sub_type = " + sqlLit(subType)
	}
	return s
}

// MissingFieldsSQL is a text[] expression: the recommended fields the asset
// row a misses, in registry order, empty when its type recommends none.
func MissingFieldsSQL(a string) string {
	rules := asset.HealthFieldRules()
	if len(rules) == 0 {
		return "ARRAY[]::text[]"
	}
	parts := make([]string, 0, len(rules))
	for _, r := range rules {
		parts = append(parts, fmt.Sprintf("CASE WHEN %s AND %s THEN %s END",
			pairSQL(a, r.Type, r.SubType), fieldMissingSQL(a, r.Field), sqlLit(r.Field)))
	}
	return "array_remove(ARRAY[" + strings.Join(parts, ", ") + "]::text[], NULL)"
}

// linkAltSQL is "the asset row a holds this alternative": a relationship of
// the asset's tenant in the rule's direction with a live peer of the listed
// types.
func linkAltSQL(a string, r asset.HealthLinkRule) string {
	self, other := "target_asset_id", "source_asset_id"
	if r.Direction == asset.LinkDirectionOut {
		self, other = other, self
	}
	peers := make([]string, 0, len(r.Peers))
	for _, p := range r.Peers {
		peers = append(peers, "("+pairSQL("hp", p.Type, p.SubType)+")")
	}
	return fmt.Sprintf(`EXISTS (SELECT 1 FROM asset_relationships har
		JOIN assets hp ON hp.id = har.%[3]s AND hp.tenant_id = har.tenant_id AND hp.deleted_at IS NULL
		WHERE har.tenant_id = %[1]s.tenant_id AND har.%[2]s = %[1]s.id AND har.relationship_type = %[4]s AND (%[5]s))`,
		a, self, other, sqlLit(string(r.Relationship)), strings.Join(peers, " OR "))
}

// MissingLinksSQL is a text[] expression: the expected links the asset row a
// misses (no alternative holds), in registry order.
func MissingLinksSQL(a string) string {
	type key struct {
		t    asset.AssetType
		sub  string
		link string
	}
	alts := map[key][]string{}
	var order []key
	for _, r := range asset.HealthLinkRules() {
		k := key{r.Type, r.SubType, r.Link}
		if _, ok := alts[k]; !ok {
			order = append(order, k)
		}
		alts[k] = append(alts[k], linkAltSQL(a, r))
	}
	if len(order) == 0 {
		return "ARRAY[]::text[]"
	}
	parts := make([]string, 0, len(order))
	for _, k := range order {
		parts = append(parts, fmt.Sprintf("CASE WHEN %s AND NOT (%s) THEN %s END",
			pairSQL(a, k.t, k.sub), strings.Join(alts[k], " OR "), sqlLit(k.link)))
	}
	return "array_remove(ARRAY[" + strings.Join(parts, ", ") + "]::text[], NULL)"
}

// HealthTracked is "the asset row a is one the health figures look at": not
// deleted, and active or stale (an inactive or archived asset asks nothing).
func HealthTracked(a string) string {
	return a + ".deleted_at IS NULL AND " + a + ".status IN ('active', 'stale')"
}

// healthFilterSQL is the `health` filter's condition: a stored fact names the
// gap (the cheap candidate set, one index probe) and the asset still has it.
func healthFilterSQL(column, recheck string) string {
	return `EXISTS (SELECT 1 FROM asset_health_facts hf WHERE hf.tenant_id = {tenant} AND hf.asset_id = a.id
		AND cardinality(hf.` + column + `) > 0) AND ` + HealthTracked("a") + ` AND cardinality(` + recheck + `) > 0`
}
