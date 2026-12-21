package assetlist

// Owner confirmation (docs/architecture/owner-confirmation.md): the one
// predicate that says which assets owners are asked about.

import "fmt"

// OwnerConfirmationEligibleSQL is true for an asset row alias a that owners
// are asked to confirm: not deleted, active or stale, with at least one
// owner of its own tenant (a user who is a member, or a group of the tenant),
// and either a crown jewel or a public asset of critical or high criticality.
// The tenant is the row's own tenant, so a foreign user or group never counts.
func OwnerConfirmationEligibleSQL(a string) string {
	return fmt.Sprintf(`(%[1]s.deleted_at IS NULL AND %[1]s.status IN ('active', 'stale')
		AND (%[1]s.is_crown_jewel OR (%[1]s.exposure = 'public' AND %[1]s.criticality IN ('critical', 'high')))
		AND EXISTS (SELECT 1 FROM asset_owners oco WHERE oco.asset_id = %[1]s.id
			AND ((oco.group_id IS NOT NULL AND oco.group_id IN (SELECT id FROM groups WHERE tenant_id = %[1]s.tenant_id))
				OR (oco.user_id IS NOT NULL AND oco.user_id IN (SELECT user_id FROM tenant_members WHERE tenant_id = %[1]s.tenant_id)))))`, a)
}

// Values of the owner_confirmation list filter.
const (
	OwnerConfirmationDue      = "due"
	OwnerConfirmationDisputed = "disputed"
	OwnerConfirmationOpen     = "open"
)

// ownerConfirmationFilterSQL is "the asset has a stored question in one of the
// states" for the asset row alias a; {tenant} is filled by the plan layer, which
// has already applied the caller's tenant and data scope.
func ownerConfirmationFilterSQL(states string) string {
	return `EXISTS (SELECT 1 FROM asset_owner_confirmations oc WHERE oc.tenant_id = {tenant} AND oc.asset_id = a.id AND oc.state IN (` + states + `))`
}
